// pybind11 bindings of the C++ core, imported as mss._mss.
#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

#include <charls/charls.h>
#include <openjpeg.h>
#include <openssl/crypto.h>
#include <oqs/oqs.h>
#include <zlib.h>

#include "mss/baselines.hpp"
#include "mss/codec.hpp"
#include "mss/crypto.hpp"
#include "mss/gf256.hpp"
#include "mss/scheme.hpp"

namespace py = pybind11;
using mss::Bytes;

namespace {

Bytes to_bytes(const py::bytes& b) {
    std::string_view v = b;  // no copy
    return Bytes(v.begin(), v.end());
}

py::bytes from_bytes(const Bytes& b) {
    return py::bytes(reinterpret_cast<const char*>(b.data()), b.size());
}

py::dict timings_dict(const mss::Timings& t) {
    py::dict d;
    for (const auto& [k, v] : t) d[py::str(k)] = v;
    return d;
}

}  // namespace

PYBIND11_MODULE(_mss, m) {
    m.doc() = "Lossless secret sharing of medical images (practical instantiation): C++ core";

    py::class_<mss::ImageData>(m, "ImageData")
        .def(py::init<>())
        .def_readwrite("width", &mss::ImageData::width)
        .def_readwrite("height", &mss::ImageData::height)
        .def_readwrite("frames", &mss::ImageData::frames)
        .def_readwrite("samples", &mss::ImageData::samples)
        .def_readwrite("bits_allocated", &mss::ImageData::bits_allocated)
        .def_readwrite("planar", &mss::ImageData::planar)
        .def_property(
            "pixels", [](const mss::ImageData& i) { return from_bytes(i.pixels); },
            [](mss::ImageData& i, const py::bytes& b) { i.pixels = to_bytes(b); })
        .def_property(
            "metadata", [](const mss::ImageData& i) { return from_bytes(i.metadata); },
            [](mss::ImageData& i, const py::bytes& b) { i.metadata = to_bytes(b); })
        .def("expected_pixel_bytes", &mss::ImageData::expected_pixel_bytes)
        .def("__eq__", &mss::ImageData::operator==)
        .def("__repr__", [](const mss::ImageData& i) {
            return "<ImageData " + std::to_string(i.width) + "x" + std::to_string(i.height) + "x" +
                   std::to_string(i.frames) + " spp=" + std::to_string(i.samples) +
                   " bits=" + std::to_string(i.bits_allocated) +
                   " pixels=" + std::to_string(i.pixels.size()) +
                   "B metadata=" + std::to_string(i.metadata.size()) + "B>";
        });

    m.def("keygen", [](const std::string& alg) {
        auto [pub, sec] = mss::generate_keys(alg);
        return py::make_tuple(from_bytes(mss::serialize_key(pub, false)),
                              from_bytes(mss::serialize_key(sec, true)));
    }, py::arg("alg") = "ML-DSA-65",
       "Returns (public_key, secret_key) as serialized key files.");

    m.def("share", [](const mss::ImageData& img, const std::string& id, unsigned t, unsigned n,
                      const py::bytes& secret_key, const std::string& codec, const std::string& pad,
                      unsigned threads, int deflate_level, std::vector<uint8_t> xs,
                      const std::string& dispersal) {
        mss::ShareParams p;
        p.id = id;
        p.t = t;
        p.n = n;
        p.xs = std::move(xs);
        p.codec.codec = mss::codec_from_string(codec);
        p.codec.deflate_level = deflate_level;
        p.pad = pad;
        p.threads = threads;
        if (dispersal == "systematic")
            p.dispersal = mss::ida::Dispersal::Systematic;
        else if (dispersal == "fermat" || dispersal == "fnt" || dispersal == "asymptotic")
            p.dispersal = mss::ida::Dispersal::Fermat;
        else if (dispersal != "vandermonde")
            throw std::invalid_argument("dispersal must be 'vandermonde', 'systematic' or 'fermat'");
        const auto sk = mss::parse_key(to_bytes(secret_key), true);
        mss::ShareResult r;
        {
            py::gil_scoped_release rel;
            r = mss::share_image(img, p, sk);
        }
        py::list shares;
        for (const auto& s : r.shares) shares.append(from_bytes(s));
        py::dict d;
        d["shares"] = shares;
        d["signed_list"] = from_bytes(r.signed_list);
        d["z_len"] = r.z_len;
        d["y_len"] = r.y_len;
        d["codec_used"] = mss::codec_name(r.compress_info.codec_used);
        d["coded_bits"] = r.compress_info.coded_bits;
        d["metadata_compressed"] = r.compress_info.metadata_bytes;
        d["pixels_compressed"] = r.compress_info.pixel_bytes;
        d["timings"] = timings_dict(r.timings);
        return d;
    }, py::arg("image"), py::arg("id"), py::arg("t"), py::arg("n"), py::arg("secret_key"),
       py::arg("codec") = "jpegls", py::arg("pad") = "none", py::arg("threads") = 1,
       py::arg("deflate_level") = 6, py::arg("xs") = std::vector<uint8_t>{},
       py::arg("dispersal") = "vandermonde");

    m.def("reconstruct", [](const std::vector<py::bytes>& shares, const py::bytes& signed_list,
                            const py::bytes& public_key, unsigned threads, bool decompress) {
        std::vector<Bytes> sh;
        sh.reserve(shares.size());
        for (const auto& s : shares) sh.push_back(to_bytes(s));
        const Bytes list = to_bytes(signed_list);
        const auto pk = mss::parse_key(to_bytes(public_key), false);
        mss::ReconstructResult r;
        {
            py::gil_scoped_release rel;
            r = mss::reconstruct_image(sh, list, pk, threads, decompress);
        }
        py::dict d;
        d["ok"] = r.report.error.empty();
        d["error"] = r.report.error;
        d["image"] = r.image ? py::cast(*r.image) : py::none();
        d["z"] = r.z ? py::object(from_bytes(*r.z)) : py::none();
        d["signature_ok"] = r.report.signature_ok;
        d["accepted"] = r.report.accepted;
        d["used"] = r.report.used;
        d["systematic_used"] = r.report.systematic_used;
        py::list rej;
        for (const auto& x : r.report.rejected) {
            py::dict e;
            e["position"] = x.position;
            e["claimed_index"] = x.claimed_index;
            e["reason"] = x.reason;
            rej.append(e);
        }
        d["rejected"] = rej;
        d["timings"] = timings_dict(r.report.timings);
        return d;
    }, py::arg("shares"), py::arg("signed_list"), py::arg("public_key"), py::arg("threads") = 1,
       py::arg("decompress") = true);

    m.def("baseline_share", [](const py::bytes& image, const std::string& scheme, unsigned t,
                               unsigned n, const py::bytes& key, unsigned threads) {
        const Bytes img = to_bytes(image), k = to_bytes(key);
        const auto sc = mss::baselines::scheme_from_string(scheme);
        mss::baselines::ShareOut r;
        {
            py::gil_scoped_release rel;
            r = mss::baselines::share(sc, img, t, n, k, threads);
        }
        py::list shares;
        for (const auto& s : r.shares) shares.append(from_bytes(s));
        py::dict d;
        d["shares"] = shares;
        d["m"] = r.m;
        d["r"] = r.r;
        d["extra"] = r.extra;
        d["timings"] = timings_dict(r.timings);
        return d;
    }, py::arg("image"), py::arg("scheme"), py::arg("t"), py::arg("n"), py::arg("key"),
       py::arg("threads") = 1,
       "Thien-Lin ('thien-lin') or Kanso-Ghebleh ('kanso-ghebleh') sharing of raw bytes.");

    m.def("baseline_permutation", [](size_t r, const py::bytes& key) {
        const auto perm = mss::baselines::keyed_permutation(r, to_bytes(key));
        return py::bytes(reinterpret_cast<const char*>(perm.data()), perm.size() * sizeof(uint32_t));
    }, py::arg("r"), py::arg("key"),
       "Keyed permutation of the baselines, as little-endian uint32 (perm[i] = source index).");
    m.def("kg_encode", [](const py::bytes& image) {
        size_t c_len = 0;
        const auto v = mss::baselines::kg_encode(to_bytes(image), &c_len);
        return py::make_tuple(py::bytes(reinterpret_cast<const char*>(v.data()), v.size()), c_len);
    }, py::arg("image"), "Kanso-Ghebleh vector V = <L | D | C> (unpadded) and |C|.");

    m.def("baseline_reconstruct", [](const std::vector<py::bytes>& shares, const py::bytes& key,
                                     unsigned threads) {
        std::vector<Bytes> sh;
        for (const auto& s : shares) sh.push_back(to_bytes(s));
        const Bytes k = to_bytes(key);
        mss::baselines::ReconstructOut r;
        {
            py::gil_scoped_release rel;
            r = mss::baselines::reconstruct(sh, k, threads);
        }
        py::dict d;
        d["pixels"] = from_bytes(r.pixels);
        d["timings"] = timings_dict(r.timings);
        return d;
    }, py::arg("shares"), py::arg("key"), py::arg("threads") = 1);

    m.def("baseline_max_participants", [](const std::string& s) {
        return mss::baselines::max_participants(mss::baselines::scheme_from_string(s));
    });

    m.def("compress", [](const mss::ImageData& img, const std::string& codec, int level) {
        mss::CodecOptions o;
        o.codec = mss::codec_from_string(codec);
        o.deflate_level = level;
        mss::CompressInfo info;
        Bytes z;
        {
            py::gil_scoped_release rel;
            z = mss::compress(img, o, &info);
        }
        return py::make_tuple(from_bytes(z), mss::codec_name(info.codec_used));
    }, py::arg("image"), py::arg("codec") = "jpegls", py::arg("deflate_level") = 6);

    m.def("decompress", [](const py::bytes& z) { return mss::decompress(to_bytes(z)); });

    m.def("versions", [] {
        py::dict d;
        d["openssl"] = OpenSSL_version(OPENSSL_VERSION);
        d["liboqs"] = OQS_version();
        d["charls"] = charls_get_version_string();
        d["openjpeg"] = opj_version();
        d["zlib"] = zlibVersion();
        d["openjph"] = mss::codec_library_version(mss::Codec::HTJ2K);
        d["libjxl"] = mss::codec_library_version(mss::Codec::JXL);
        d["gf256_kernel"] = mss::gf256::kernel_name();
        return d;
    });
    m.def("padded_length", &mss::padded_length);
    m.def("codec_available", [](const std::string& c) {
        return mss::codec_available(mss::codec_from_string(c));
    });
    m.def("kernel_name", &mss::gf256::kernel_name);
    m.def("force_scalar", &mss::gf256::force_scalar);
    m.def("available_sig_algs", &mss::crypto::available_sig_algs);
    m.def("canonical_sig_alg", &mss::crypto::canonical_sig_alg);
    m.def("sha3_256", [](const py::bytes& b) {
        auto d = mss::crypto::sha3_256(to_bytes(b));
        return py::bytes(reinterpret_cast<const char*>(d.data()), d.size());
    });
}
