#include "codec_extra.hpp"

#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#include "mss/bytes.hpp"

#ifdef MSS_HAVE_HTJ2K
#include <openjph/ojph_arch.h>
#include <openjph/ojph_codestream.h>
#include <openjph/ojph_file.h>
#include <openjph/ojph_mem.h>
#include <openjph/ojph_params.h>
#include <openjph/ojph_version.h>
#endif
#ifdef MSS_HAVE_JXL
#include <jxl/decode.h>
#include <jxl/encode.h>
#endif

namespace mss::detail {
namespace {

[[maybe_unused]] inline size_t sample_index(const ImageData& img, size_t pix, unsigned c) {
    const size_t npix = static_cast<size_t>(img.width) * img.height;
    return img.planar == 1 ? c * npix + pix : pix * img.samples + c;
}
[[maybe_unused]] inline uint32_t get(const ImageData& img, const uint8_t* f, size_t idx) {
    if (img.bits_allocated == 8) return f[idx];
    return static_cast<uint32_t>(f[2 * idx]) | (static_cast<uint32_t>(f[2 * idx + 1]) << 8);
}
[[maybe_unused]] inline void put(const ImageData& img, uint8_t* f, size_t idx, uint32_t v) {
    if (img.bits_allocated == 8) {
        f[idx] = static_cast<uint8_t>(v);
    } else {
        f[2 * idx] = static_cast<uint8_t>(v);
        f[2 * idx + 1] = static_cast<uint8_t>(v >> 8);
    }
}

}  // namespace

// ======================================================================= HTJ2K
#ifdef MSS_HAVE_HTJ2K
bool htj2k_available() { return true; }
std::string htj2k_version() {
    return std::to_string(OPENJPH_VERSION_MAJOR) + "." + std::to_string(OPENJPH_VERSION_MINOR) +
           "." + std::to_string(OPENJPH_VERSION_PATCH);
}

namespace {
ojph::ui32 levels_for(uint32_t w, uint32_t h) {
    ojph::ui32 l = 0;  // at most 5, and keep the lowest band at least 1 sample wide
    while (l < 5 && (w >> (l + 1)) >= 1 && (h >> (l + 1)) >= 1) ++l;
    return l;
}
}  // namespace

Bytes htj2k_encode(const ImageData& img, const uint8_t* frame, uint8_t bits) {
    const ojph::ui32 nc = img.samples, w = img.width, h = img.height;
    ojph::codestream cs;
    ojph::param_siz siz = cs.access_siz();
    siz.set_image_extent(ojph::point(w, h));
    siz.set_num_components(nc);
    for (ojph::ui32 c = 0; c < nc; ++c) siz.set_component(c, ojph::point(1, 1), bits, false);
    siz.set_image_offset(ojph::point(0, 0));
    siz.set_tile_size(ojph::size(0, 0));
    siz.set_tile_offset(ojph::point(0, 0));
    ojph::param_cod cod = cs.access_cod();
    cod.set_num_decomposition(levels_for(w, h));
    cod.set_block_dims(64, 64);
    cod.set_progression_order("RPCL");
    cod.set_color_transform(nc == 3);  // reversible colour transform for RGB
    cod.set_reversible(true);
    cs.set_planar(nc != 3);

    ojph::mem_outfile out;
    out.open(static_cast<size_t>(w) * h * nc + 4096);
    cs.write_headers(&out);
    ojph::ui32 comp = 0;
    ojph::line_buf* line = cs.exchange(nullptr, comp);
    // Planar (one component at a time) or, with the colour transform, row by
    // row with the components interleaved: exchange() tells which comes next.
    std::vector<ojph::ui32> row_of(nc, 0);
    const ojph::ui32 total = h * nc;
    for (ojph::ui32 k = 0; k < total; ++k) {
        const ojph::ui32 y = row_of[comp]++;
        const size_t base = static_cast<size_t>(y) * w;
        if (line->flags & ojph::line_buf::LFT_64BIT) {
            for (ojph::ui32 x = 0; x < w; ++x)
                line->i64[x] = get(img, frame, sample_index(img, base + x, comp));
        } else {
            for (ojph::ui32 x = 0; x < w; ++x)
                line->i32[x] = static_cast<ojph::si32>(get(img, frame, sample_index(img, base + x, comp)));
        }
        line = cs.exchange(line, comp);
    }
    cs.flush();
    const size_t len = static_cast<size_t>(out.tell());
    Bytes res(out.get_data(), out.get_data() + len);
    cs.close();
    return res;
}

void htj2k_decode(const ImageData& img, const uint8_t* src, size_t n, uint8_t* frame) {
    ojph::mem_infile in;
    in.open(src, n);
    ojph::codestream cs;
    cs.read_headers(&in);
    ojph::param_siz siz = cs.access_siz();
    const ojph::ui32 nc = siz.get_num_components();
    if (nc != img.samples || siz.get_image_extent().x != img.width ||
        siz.get_image_extent().y != img.height)
        throw FormatError("HTJ2K: unexpected geometry");
    cs.set_planar(cs.access_cod().is_using_color_transform() ? false : true);
    cs.create();
    const ojph::ui32 w = img.width, h = img.height;
    const uint32_t maxv = img.bits_allocated == 8 ? 0xFFu : 0xFFFFu;
    std::vector<ojph::ui32> row_of(nc, 0);
    for (ojph::ui32 k = 0; k < h * nc; ++k) {
        ojph::ui32 comp = 0;
        ojph::line_buf* line = cs.pull(comp);
        const ojph::ui32 y = row_of[comp]++;
        const size_t base = static_cast<size_t>(y) * w;
        for (ojph::ui32 x = 0; x < w; ++x) {
            const int64_t v = (line->flags & ojph::line_buf::LFT_64BIT) ? line->i64[x] : line->i32[x];
            if (v < 0 || v > static_cast<int64_t>(maxv)) {
                cs.close();
                throw FormatError("HTJ2K: sample out of range");
            }
            put(img, frame, sample_index(img, base + x, comp), static_cast<uint32_t>(v));
        }
    }
    cs.close();
}
#else
bool htj2k_available() { return false; }
std::string htj2k_version() { return "not built"; }
Bytes htj2k_encode(const ImageData&, const uint8_t*, uint8_t) {
    throw std::runtime_error("HTJ2K codec not available: build with OpenJPH");
}
void htj2k_decode(const ImageData&, const uint8_t*, size_t, uint8_t*) {
    throw std::runtime_error("HTJ2K codec not available: build with OpenJPH");
}
#endif

// ===================================================================== JPEG XL
#ifdef MSS_HAVE_JXL
bool jxl_available() { return true; }
std::string jxl_version() {
    const uint32_t v = JxlEncoderVersion();
    return std::to_string(v / 1000000) + "." + std::to_string(v / 1000 % 1000) + "." +
           std::to_string(v % 1000);
}

namespace {
struct EncGuard {
    JxlEncoder* e = JxlEncoderCreate(nullptr);
    ~EncGuard() { JxlEncoderDestroy(e); }
};
struct DecGuard {
    JxlDecoder* d = JxlDecoderCreate(nullptr);
    ~DecGuard() { JxlDecoderDestroy(d); }
};
// libjxl takes interleaved samples; planar RGB is converted.
Bytes interleaved(const ImageData& img, const uint8_t* frame) {
    const size_t npix = static_cast<size_t>(img.width) * img.height, bps = img.bits_allocated / 8;
    Bytes out(npix * img.samples * bps);
    for (size_t p = 0; p < npix; ++p)
        for (unsigned c = 0; c < img.samples; ++c)
            std::memcpy(&out[(p * img.samples + c) * bps], &frame[(c * npix + p) * bps], bps);
    return out;
}
}  // namespace

Bytes jxl_encode(const ImageData& img, const uint8_t* frame, uint8_t bits, int effort) {
    EncGuard g;
    if (!g.e) throw std::runtime_error("libjxl: encoder");
    JxlEncoderUseContainer(g.e, JXL_FALSE);
    JxlBasicInfo info;
    JxlEncoderInitBasicInfo(&info);
    info.xsize = img.width;
    info.ysize = img.height;
    info.bits_per_sample = bits;
    info.exponent_bits_per_sample = 0;
    info.num_color_channels = img.samples == 3 ? 3 : 1;
    info.num_extra_channels = 0;
    info.uses_original_profile = JXL_TRUE;
    if (JxlEncoderSetBasicInfo(g.e, &info) != JXL_ENC_SUCCESS) throw std::runtime_error("libjxl: basic info");
    JxlColorEncoding ce;
    JxlColorEncodingSetToSRGB(&ce, img.samples == 1 ? JXL_TRUE : JXL_FALSE);
    if (JxlEncoderSetColorEncoding(g.e, &ce) != JXL_ENC_SUCCESS) throw std::runtime_error("libjxl: colour");
    JxlEncoderFrameSettings* fs = JxlEncoderFrameSettingsCreate(g.e, nullptr);
    JxlEncoderSetFrameLossless(fs, JXL_TRUE);
    JxlEncoderFrameSettingsSetOption(fs, JXL_ENC_FRAME_SETTING_EFFORT, effort);
    JxlBitDepth bd{JXL_BIT_DEPTH_FROM_CODESTREAM, 0, 0};  // samples are in [0, 2^bits)
    if (JxlEncoderSetFrameBitDepth(fs, &bd) != JXL_ENC_SUCCESS) throw std::runtime_error("libjxl: bit depth");
    JxlPixelFormat pf{img.samples, img.bits_allocated == 8 ? JXL_TYPE_UINT8 : JXL_TYPE_UINT16,
                      JXL_LITTLE_ENDIAN, 0};
    const size_t flen = static_cast<size_t>(img.width) * img.height * img.samples * (img.bits_allocated / 8);
    Bytes tmp;
    const uint8_t* data = frame;
    if (img.samples > 1 && img.planar == 1) {
        tmp = interleaved(img, frame);
        data = tmp.data();
    }
    if (JxlEncoderAddImageFrame(fs, &pf, data, flen) != JXL_ENC_SUCCESS)
        throw std::runtime_error("libjxl: add frame");
    JxlEncoderCloseInput(g.e);
    Bytes out(flen / 2 + 4096);
    uint8_t* next = out.data();
    size_t avail = out.size();
    JxlEncoderStatus st;
    while ((st = JxlEncoderProcessOutput(g.e, &next, &avail)) == JXL_ENC_NEED_MORE_OUTPUT) {
        const size_t used = next - out.data();
        out.resize(out.size() * 2);
        next = out.data() + used;
        avail = out.size() - used;
    }
    if (st != JXL_ENC_SUCCESS) throw std::runtime_error("libjxl: encode");
    out.resize(next - out.data());
    return out;
}

void jxl_decode(const ImageData& img, const uint8_t* src, size_t n, uint8_t* frame) {
    DecGuard g;
    if (!g.d) throw std::runtime_error("libjxl: decoder");
    JxlDecoderSubscribeEvents(g.d, JXL_DEC_BASIC_INFO | JXL_DEC_FULL_IMAGE);
    JxlDecoderSetKeepOrientation(g.d, JXL_TRUE);
    JxlDecoderSetInput(g.d, src, n);
    JxlDecoderCloseInput(g.d);
    JxlPixelFormat pf{img.samples, img.bits_allocated == 8 ? JXL_TYPE_UINT8 : JXL_TYPE_UINT16,
                      JXL_LITTLE_ENDIAN, 0};
    const size_t flen = static_cast<size_t>(img.width) * img.height * img.samples * (img.bits_allocated / 8);
    const bool planar_rgb = img.samples > 1 && img.planar == 1;
    Bytes tmp(planar_rgb ? flen : 0);
    uint8_t* dst = planar_rgb ? tmp.data() : frame;
    bool done = false;
    for (;;) {
        const JxlDecoderStatus st = JxlDecoderProcessInput(g.d);
        if (st == JXL_DEC_BASIC_INFO) {
            JxlBasicInfo info;
            JxlDecoderGetBasicInfo(g.d, &info);
            if (info.xsize != img.width || info.ysize != img.height ||
                info.num_color_channels != (img.samples == 3 ? 3u : 1u))
                throw FormatError("JPEG XL: unexpected geometry");
        } else if (st == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
            size_t need = 0;
            if (JxlDecoderImageOutBufferSize(g.d, &pf, &need) != JXL_DEC_SUCCESS || need != flen)
                throw FormatError("JPEG XL: unexpected frame size");
            if (JxlDecoderSetImageOutBuffer(g.d, &pf, dst, flen) != JXL_DEC_SUCCESS)
                throw FormatError("JPEG XL: output buffer");
            JxlBitDepth bd{JXL_BIT_DEPTH_FROM_CODESTREAM, 0, 0};
            if (JxlDecoderSetImageOutBitDepth(g.d, &bd) != JXL_DEC_SUCCESS)
                throw FormatError("JPEG XL: output bit depth");
        } else if (st == JXL_DEC_FULL_IMAGE) {
            done = true;
        } else if (st == JXL_DEC_SUCCESS) {
            break;
        } else {
            throw FormatError("JPEG XL: corrupt stream");
        }
    }
    if (!done) throw FormatError("JPEG XL: no image");
    if (planar_rgb) {
        const size_t npix = static_cast<size_t>(img.width) * img.height, bps = img.bits_allocated / 8;
        for (size_t p = 0; p < npix; ++p)
            for (unsigned c = 0; c < img.samples; ++c)
                std::memcpy(&frame[(c * npix + p) * bps], &tmp[(p * img.samples + c) * bps], bps);
    }
}
#else
bool jxl_available() { return false; }
std::string jxl_version() { return "not built"; }
Bytes jxl_encode(const ImageData&, const uint8_t*, uint8_t, int) {
    throw std::runtime_error("JPEG XL codec not available: build with libjxl");
}
void jxl_decode(const ImageData&, const uint8_t*, size_t, uint8_t*) {
    throw std::runtime_error("JPEG XL codec not available: build with libjxl");
}
#endif

}  // namespace mss::detail
