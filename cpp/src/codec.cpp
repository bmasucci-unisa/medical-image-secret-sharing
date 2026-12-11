#include "mss/codec.hpp"

#include <charls/charls.h>
#include <openjpeg.h>
#include <zlib.h>

#include <algorithm>
#include <cstring>
#include <stdexcept>

#include "codec_extra.hpp"
#include "mss/bytes.hpp"

namespace mss {
namespace {

constexpr char kMagic[4] = {'M', 'S', 'Z', '1'};

// ---------------------------------------------------------------- deflate
Bytes deflate_bytes(const uint8_t* p, size_t n, int level) {
    z_stream zs{};
    if (deflateInit(&zs, level) != Z_OK) throw std::runtime_error("zlib: deflateInit");
    Bytes out(deflateBound(&zs, static_cast<uLong>(n)) + 16);
    zs.next_in = const_cast<Bytef*>(p);
    zs.avail_in = static_cast<uInt>(n);
    zs.next_out = out.data();
    zs.avail_out = static_cast<uInt>(out.size());
    int rc = deflate(&zs, Z_FINISH);
    deflateEnd(&zs);
    if (rc != Z_STREAM_END) throw std::runtime_error("zlib: deflate");
    out.resize(zs.total_out);
    return out;
}

Bytes inflate_bytes(const uint8_t* p, size_t n, size_t raw_len) {
    Bytes out(raw_len + 1);  // one spare byte: zlib needs output space even for empty data
    z_stream zs{};
    if (inflateInit(&zs) != Z_OK) throw std::runtime_error("zlib: inflateInit");
    zs.next_in = const_cast<Bytef*>(p);
    zs.avail_in = static_cast<uInt>(n);
    zs.next_out = out.data();
    zs.avail_out = static_cast<uInt>(out.size());
    int rc = inflate(&zs, Z_FINISH);
    const size_t got = zs.total_out;
    inflateEnd(&zs);
    if (rc != Z_STREAM_END || got != raw_len) throw FormatError("zlib: corrupt deflate stream");
    out.resize(raw_len);
    return out;
}

// ---------------------------------------------------------------- helpers
unsigned bit_width(uint32_t v) {
    unsigned b = 0;
    while (v) {
        ++b;
        v >>= 1;
    }
    return b;
}

// Smallest bit depth that holds every sample, adjusted so that the codecs
// return samples in a container of bits_allocated bits.
uint8_t coded_bits_for(const ImageData& img) {
    uint32_t mx = 0;
    if (img.bits_allocated == 8) {
        for (uint8_t v : img.pixels) mx = std::max<uint32_t>(mx, v);
        return static_cast<uint8_t>(std::max(2u, bit_width(mx)));
    }
    const size_t cnt = img.pixels.size() / 2;
    const uint8_t* p = img.pixels.data();
    for (size_t i = 0; i < cnt; ++i)
        mx = std::max<uint32_t>(mx, static_cast<uint32_t>(p[2 * i]) | (p[2 * i + 1] << 8));
    return static_cast<uint8_t>(std::max(9u, bit_width(mx)));
}

// ---------------------------------------------------------------- JPEG-LS
charls::interleave_mode jls_mode(const ImageData& img) {
    if (img.samples == 1 || img.planar == 1) return charls::interleave_mode::none;
    return charls::interleave_mode::sample;
}

Bytes jls_encode(const ImageData& img, const uint8_t* frame, size_t frame_len, uint8_t bits) {
    charls::jpegls_encoder enc;
    enc.frame_info({img.width, img.height, bits, img.samples}).interleave_mode(jls_mode(img));
    Bytes out(enc.estimated_destination_size());
    enc.destination(out);
    const size_t n = enc.encode(frame, frame_len);
    out.resize(n);
    return out;
}

void jls_decode(const uint8_t* src, size_t n, uint8_t* dst, size_t frame_len) {
    charls::jpegls_decoder dec(src, n, true);
    if (dec.destination_size() != frame_len) throw FormatError("JPEG-LS: unexpected frame size");
    dec.decode(dst, frame_len);
}

// ---------------------------------------------------------------- JPEG 2000
struct MemStream {
    Bytes* out = nullptr;      // when writing
    const uint8_t* in = nullptr;  // when reading
    size_t len = 0;
    size_t pos = 0;
};

OPJ_SIZE_T ms_write(void* buf, OPJ_SIZE_T n, void* user) {
    auto* s = static_cast<MemStream*>(user);
    if (s->pos + n > s->out->size()) s->out->resize(s->pos + n);
    std::memcpy(s->out->data() + s->pos, buf, n);
    s->pos += n;
    return n;
}
OPJ_SIZE_T ms_read(void* buf, OPJ_SIZE_T n, void* user) {
    auto* s = static_cast<MemStream*>(user);
    if (s->pos >= s->len) return static_cast<OPJ_SIZE_T>(-1);
    n = std::min<OPJ_SIZE_T>(n, s->len - s->pos);
    std::memcpy(buf, s->in + s->pos, n);
    s->pos += n;
    return n;
}
OPJ_OFF_T ms_skip(OPJ_OFF_T n, void* user) {
    auto* s = static_cast<MemStream*>(user);
    const size_t lim = s->out ? SIZE_MAX : s->len;
    if (n < 0 && static_cast<size_t>(-n) > s->pos) return -1;
    size_t np = s->pos + n;
    if (np > lim) np = lim;
    OPJ_OFF_T moved = static_cast<OPJ_OFF_T>(np) - static_cast<OPJ_OFF_T>(s->pos);
    s->pos = np;
    if (s->out && s->pos > s->out->size()) s->out->resize(s->pos);
    return moved;
}
OPJ_BOOL ms_seek(OPJ_OFF_T n, void* user) {
    auto* s = static_cast<MemStream*>(user);
    if (n < 0) return OPJ_FALSE;
    if (!s->out && static_cast<size_t>(n) > s->len) return OPJ_FALSE;
    s->pos = static_cast<size_t>(n);
    if (s->out && s->pos > s->out->size()) s->out->resize(s->pos);
    return OPJ_TRUE;
}
void quiet(const char*, void*) {}

struct OpjGuard {
    opj_codec_t* codec = nullptr;
    opj_stream_t* stream = nullptr;
    opj_image_t* image = nullptr;
    ~OpjGuard() {
        if (stream) opj_stream_destroy(stream);
        if (codec) opj_destroy_codec(codec);
        if (image) opj_image_destroy(image);
    }
};

size_t bytes_per_sample(const ImageData& img) { return img.bits_allocated / 8; }

uint32_t sample_at(const ImageData& img, const uint8_t* frame, size_t pix, unsigned c) {
    const size_t npix = static_cast<size_t>(img.width) * img.height;
    const size_t idx = img.planar == 1 ? c * npix + pix : pix * img.samples + c;
    if (img.bits_allocated == 8) return frame[idx];
    return static_cast<uint32_t>(frame[2 * idx]) | (static_cast<uint32_t>(frame[2 * idx + 1]) << 8);
}

void set_sample(const ImageData& img, uint8_t* frame, size_t pix, unsigned c, uint32_t v) {
    const size_t npix = static_cast<size_t>(img.width) * img.height;
    const size_t idx = img.planar == 1 ? c * npix + pix : pix * img.samples + c;
    if (img.bits_allocated == 8) {
        frame[idx] = static_cast<uint8_t>(v);
    } else {
        frame[2 * idx] = static_cast<uint8_t>(v);
        frame[2 * idx + 1] = static_cast<uint8_t>(v >> 8);
    }
}

Bytes j2k_encode(const ImageData& img, const uint8_t* frame, uint8_t bits) {
    OpjGuard g;
    std::vector<opj_image_cmptparm_t> cp(img.samples);
    for (auto& c : cp) {
        std::memset(&c, 0, sizeof c);
        c.dx = c.dy = 1;
        c.w = img.width;
        c.h = img.height;
        c.prec = bits;
        c.sgnd = 0;
    }
    g.image = opj_image_create(img.samples, cp.data(),
                               img.samples >= 3 ? OPJ_CLRSPC_SRGB : OPJ_CLRSPC_GRAY);
    if (!g.image) throw std::runtime_error("OpenJPEG: image_create");
    g.image->x0 = g.image->y0 = 0;
    g.image->x1 = img.width;
    g.image->y1 = img.height;
    const size_t npix = static_cast<size_t>(img.width) * img.height;
    for (unsigned c = 0; c < img.samples; ++c) {
        OPJ_INT32* d = g.image->comps[c].data;
        for (size_t p = 0; p < npix; ++p) d[p] = static_cast<OPJ_INT32>(sample_at(img, frame, p, c));
    }

    opj_cparameters_t par;
    opj_set_default_encoder_parameters(&par);
    par.tcp_numlayers = 1;
    par.tcp_rates[0] = 0;  // lossless
    par.cp_disto_alloc = 1;
    par.irreversible = 0;  // reversible 5/3 wavelet
    par.tcp_mct = img.samples == 3 ? 1 : 0;  // reversible colour transform
    unsigned levels = 1;
    for (uint32_t m = std::min(img.width, img.height); m > 1 && levels < 6; m >>= 1) ++levels;
    par.numresolution = static_cast<int>(levels);

    g.codec = opj_create_compress(OPJ_CODEC_J2K);
    opj_set_info_handler(g.codec, quiet, nullptr);
    opj_set_warning_handler(g.codec, quiet, nullptr);
    opj_set_error_handler(g.codec, quiet, nullptr);
    if (!opj_setup_encoder(g.codec, &par, g.image)) throw std::runtime_error("OpenJPEG: setup_encoder");

    Bytes out;
    out.reserve(npix * img.samples * bytes_per_sample(img) / 2 + 1024);
    MemStream ms;
    ms.out = &out;
    g.stream = opj_stream_create(1 << 16, OPJ_FALSE);
    opj_stream_set_user_data(g.stream, &ms, nullptr);
    opj_stream_set_write_function(g.stream, ms_write);
    opj_stream_set_skip_function(g.stream, ms_skip);
    opj_stream_set_seek_function(g.stream, ms_seek);
    if (!opj_start_compress(g.codec, g.image, g.stream) || !opj_encode(g.codec, g.stream) ||
        !opj_end_compress(g.codec, g.stream))
        throw std::runtime_error("OpenJPEG: encode failed");
    opj_stream_destroy(g.stream);  // flushes
    g.stream = nullptr;
    out.resize(ms.pos > out.size() ? ms.pos : out.size());
    return out;
}

void j2k_decode(const ImageData& img, const uint8_t* src, size_t n, uint8_t* frame) {
    OpjGuard g;
    MemStream ms;
    ms.in = src;
    ms.len = n;
    g.stream = opj_stream_create(1 << 16, OPJ_TRUE);
    opj_stream_set_user_data(g.stream, &ms, nullptr);
    opj_stream_set_user_data_length(g.stream, n);
    opj_stream_set_read_function(g.stream, ms_read);
    opj_stream_set_skip_function(g.stream, ms_skip);
    opj_stream_set_seek_function(g.stream, ms_seek);
    g.codec = opj_create_decompress(OPJ_CODEC_J2K);
    opj_set_info_handler(g.codec, quiet, nullptr);
    opj_set_warning_handler(g.codec, quiet, nullptr);
    opj_set_error_handler(g.codec, quiet, nullptr);
    opj_dparameters_t par;
    opj_set_default_decoder_parameters(&par);
    if (!opj_setup_decoder(g.codec, &par)) throw std::runtime_error("OpenJPEG: setup_decoder");
    if (!opj_read_header(g.stream, g.codec, &g.image) || !opj_decode(g.codec, g.stream, g.image) ||
        !opj_end_decompress(g.codec, g.stream))
        throw FormatError("OpenJPEG: decode failed");
    if (g.image->numcomps != img.samples || g.image->comps[0].w != img.width ||
        g.image->comps[0].h != img.height)
        throw FormatError("OpenJPEG: unexpected image geometry");
    const size_t npix = static_cast<size_t>(img.width) * img.height;
    for (unsigned c = 0; c < img.samples; ++c) {
        const OPJ_INT32* d = g.image->comps[c].data;
        for (size_t p = 0; p < npix; ++p) set_sample(img, frame, p, c, static_cast<uint32_t>(d[p]));
    }
}

bool codec_applies(const ImageData& img) {
    return (img.bits_allocated == 8 || img.bits_allocated == 16) && img.width > 0 &&
           img.height > 0 && img.frames > 0 && (img.samples == 1 || img.samples == 3) &&
           img.pixels.size() == img.expected_pixel_bytes();
}

}  // namespace

Codec codec_from_string(const std::string& s) {
    if (s == "none" || s == "raw") return Codec::None;
    if (s == "deflate" || s == "zlib") return Codec::Deflate;
    if (s == "jpegls" || s == "jpeg-ls" || s == "jls") return Codec::JpegLS;
    if (s == "j2k" || s == "jpeg2000" || s == "openjpeg") return Codec::J2K;
    if (s == "htj2k" || s == "jph" || s == "openjph") return Codec::HTJ2K;
    if (s == "jxl" || s == "jpegxl" || s == "jpeg-xl") return Codec::JXL;
    throw std::invalid_argument("unknown codec: " + s + " (none, deflate, jpegls, j2k, htj2k, jxl)");
}

std::string codec_name(Codec c) {
    switch (c) {
        case Codec::None: return "none";
        case Codec::Deflate: return "deflate";
        case Codec::JpegLS: return "jpegls";
        case Codec::J2K: return "j2k";
        case Codec::HTJ2K: return "htj2k";
        case Codec::JXL: return "jxl";
    }
    return "?";
}

bool codec_available(Codec c) {
    if (c == Codec::HTJ2K) return detail::htj2k_available();
    if (c == Codec::JXL) return detail::jxl_available();
    return true;
}

std::string codec_library_version(Codec c) {
    switch (c) {
        case Codec::JpegLS: return charls_get_version_string();
        case Codec::J2K: return opj_version();
        case Codec::HTJ2K: return detail::htj2k_version();
        case Codec::JXL: return detail::jxl_version();
        case Codec::Deflate: return zlibVersion();
        default: return "";
    }
}

size_t ImageData::expected_pixel_bytes() const {
    if (bits_allocated % 8 != 0) return pixels.size();  // e.g. 1-bit: opaque to the codec layer
    return static_cast<size_t>(frames) * height * width * samples * (bits_allocated / 8);
}

bool ImageData::operator==(const ImageData& o) const {
    return width == o.width && height == o.height && frames == o.frames && samples == o.samples &&
           bits_allocated == o.bits_allocated && planar == o.planar && pixels == o.pixels &&
           metadata == o.metadata;
}

Bytes compress(const ImageData& img, const CodecOptions& opt, CompressInfo* info) {
    Codec codec = opt.codec;
    if (!codec_available(codec))
        throw std::runtime_error("codec " + codec_name(codec) + " not available in this build");
    const bool image_codec = codec == Codec::JpegLS || codec == Codec::J2K ||
                             codec == Codec::HTJ2K || codec == Codec::JXL;
    if (image_codec && !codec_applies(img)) codec = Codec::Deflate;
    if (img.pixels.empty() && codec != Codec::None) codec = Codec::Deflate;

    uint8_t bits = 0;
    if (codec != Codec::None && codec != Codec::Deflate) bits = coded_bits_for(img);

    Writer w;
    w.raw(kMagic, 4);
    w.u8(static_cast<uint8_t>(codec));
    w.u32(img.width);
    w.u32(img.height);
    w.u32(img.frames);
    w.u8(img.samples);
    w.u8(img.bits_allocated);
    w.u8(img.planar);
    w.u8(bits);
    const size_t core_at = w.reserve_u64();

    const Bytes meta = deflate_bytes(img.metadata.data(), img.metadata.size(), opt.deflate_level);
    w.u64(img.metadata.size());
    w.blob64(meta);
    const size_t pix_start = w.buf.size();

    switch (codec) {
        case Codec::None:
            w.u32(1);
            w.blob64(img.pixels);
            break;
        case Codec::Deflate: {
            w.u32(1);
            w.u64(img.pixels.size());  // raw length, then the deflated part
            w.blob64(deflate_bytes(img.pixels.data(), img.pixels.size(), opt.deflate_level));
            break;
        }
        case Codec::JpegLS:
        case Codec::J2K:
        case Codec::HTJ2K:
        case Codec::JXL: {
            const size_t flen = img.expected_pixel_bytes() / img.frames;
            w.u32(img.frames);
            for (uint32_t f = 0; f < img.frames; ++f) {
                const uint8_t* fr = img.pixels.data() + f * flen;
                switch (codec) {
                    case Codec::JpegLS: w.blob64(jls_encode(img, fr, flen, bits)); break;
                    case Codec::J2K: w.blob64(j2k_encode(img, fr, bits)); break;
                    case Codec::HTJ2K: w.blob64(detail::htj2k_encode(img, fr, bits)); break;
                    default: w.blob64(detail::jxl_encode(img, fr, bits, opt.jxl_effort)); break;
                }
            }
            break;
        }
    }
    w.patch_u64(core_at, w.buf.size());
    if (info) {
        info->codec_used = codec;
        info->coded_bits = bits;
        info->metadata_bytes = meta.size();
        info->pixel_bytes = w.buf.size() - pix_start;
    }
    return std::move(w.buf);
}

ImageData decompress(const Bytes& z) {
    Reader r(z);
    if (std::memcmp(r.raw(4), kMagic, 4) != 0) throw FormatError("not a compressed image (bad magic)");
    const auto codec = static_cast<Codec>(r.u8());
    ImageData img;
    img.width = r.u32();
    img.height = r.u32();
    img.frames = r.u32();
    img.samples = r.u8();
    img.bits_allocated = r.u8();
    img.planar = r.u8();
    r.u8();  // coded bits (informational)
    const uint64_t core_len = r.u64();
    if (core_len > z.size()) throw FormatError("compressed image is truncated");
    Reader body(z.data(), static_cast<size_t>(core_len));
    body.raw(r.offset());

    const uint64_t meta_raw = body.u64();
    const Bytes meta = body.blob64();
    img.metadata = inflate_bytes(meta.data(), meta.size(), static_cast<size_t>(meta_raw));

    const uint32_t parts = body.u32();
    switch (codec) {
        case Codec::None:
            if (parts != 1) throw FormatError("bad part count");
            img.pixels = body.blob64();
            break;
        case Codec::Deflate: {
            if (parts != 1) throw FormatError("bad part count");
            const uint64_t raw = body.u64();
            const Bytes d = body.blob64();
            img.pixels = inflate_bytes(d.data(), d.size(), static_cast<size_t>(raw));
            break;
        }
        case Codec::JpegLS:
        case Codec::J2K:
        case Codec::HTJ2K:
        case Codec::JXL: {
            if (!codec_available(codec))
                throw std::runtime_error("codec " + codec_name(codec) + " not available in this build");
            if (parts != img.frames || !img.frames) throw FormatError("bad part count");
            if (img.bits_allocated != 8 && img.bits_allocated != 16) throw FormatError("bad bit depth");
            img.pixels.resize(img.expected_pixel_bytes());
            const size_t flen = img.pixels.size() / img.frames;
            for (uint32_t f = 0; f < img.frames; ++f) {
                const uint64_t n = body.u64();
                const uint8_t* p = body.raw(static_cast<size_t>(n));
                uint8_t* dst = img.pixels.data() + f * flen;
                if (codec == Codec::JpegLS)
                    jls_decode(p, static_cast<size_t>(n), dst, flen);
                else if (codec == Codec::J2K)
                    j2k_decode(img, p, static_cast<size_t>(n), dst);
                else if (codec == Codec::HTJ2K)
                    detail::htj2k_decode(img, p, static_cast<size_t>(n), dst);
                else
                    detail::jxl_decode(img, p, static_cast<size_t>(n), dst);
            }
            break;
        }
        default:
            throw FormatError("unknown codec in compressed image");
    }
    if (!body.done()) throw FormatError("trailing data in compressed image");
    return img;
}

size_t padded_length(size_t len, const std::string& policy) {
    if (policy.empty() || policy == "none") return len;
    if (policy.rfind("pow2", 0) == 0) {
        unsigned k = 0;
        if (policy.size() > 5 && policy[4] == ':') k = static_cast<unsigned>(std::stoul(policy.substr(5)));
        if (len <= 1) return len;
        unsigned e = 0;
        while ((size_t{1} << (e + 1)) <= len) ++e;  // 2^e <= len < 2^{e+1}
        if (k == 0) return (size_t{1} << e) == len ? len : (size_t{1} << (e + 1));
        const size_t step = e > k ? (size_t{1} << (e - k)) : 1;
        return (len + step - 1) / step * step;
    }
    const size_t m = static_cast<size_t>(std::stoull(policy));
    if (m == 0) throw std::invalid_argument("padding: multiple must be positive");
    return (len + m - 1) / m * m;
}

}  // namespace mss
