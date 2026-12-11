// Command-line front end of the C++ core.
//
//   mss keygen      --alg ML-DSA-65 --pub dealer.pub --sec dealer.sec
//   mss share       --in FILE --out DIR --t T --n N --sec dealer.sec
//                   [--id ID] [--codec jpegls|j2k|deflate|none] [--pad POLICY]
//                   [--raw WxHxFRAMES:SAMPLES:BITS[:PLANAR]] [--threads K]
//   mss reconstruct --pub dealer.pub --list DIR/list.msl --out FILE SHARE...
//   mss algs
//
// Without --raw the input file is treated as opaque bytes (deflated). With
// --raw it is taken as raw little-endian pixels of the given geometry, so the
// image codecs apply. DICOM files are handled by the Python layer, which
// separates the pixel data from the header.
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include "mss/gf256.hpp"
#include "mss/scheme.hpp"

namespace fs = std::filesystem;
using mss::Bytes;

namespace {

Bytes read_file(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open " + p.string());
    return Bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

void write_file(const fs::path& p, const Bytes& b) {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    if (!f) throw std::runtime_error("cannot write " + p.string());
    f.write(reinterpret_cast<const char*>(b.data()), static_cast<std::streamsize>(b.size()));
}

struct Args {
    std::map<std::string, std::string> opt;
    std::vector<std::string> pos;
    std::string get(const std::string& k, const std::string& def = "") const {
        auto it = opt.find(k);
        if (it != opt.end()) return it->second;
        if (def.empty()) throw std::runtime_error("missing --" + k);
        return def;
    }
    bool has(const std::string& k) const { return opt.count(k) > 0; }
};

Args parse(int argc, char** argv, int from) {
    Args a;
    for (int i = from; i < argc; ++i) {
        std::string s = argv[i];
        if (s.rfind("--", 0) == 0) {
            if (i + 1 >= argc) throw std::runtime_error("missing value for " + s);
            a.opt[s.substr(2)] = argv[++i];
        } else {
            a.pos.push_back(s);
        }
    }
    return a;
}

void print_timings(const mss::Timings& t) {
    for (const auto& [k, v] : t) std::fprintf(stderr, "  %-18s %10.3f ms\n", k.c_str(), v);
}

int usage() {
    std::cerr << "usage: mss keygen|share|reconstruct|algs [options]  (see the README)\n";
    return 2;
}

int cmd_keygen(const Args& a) {
    auto [pub, sec] = mss::generate_keys(a.get("alg", "ML-DSA-65"));
    write_file(a.get("pub"), mss::serialize_key(pub, false));
    write_file(a.get("sec"), mss::serialize_key(sec, true));
    std::cerr << "generated " << pub.alg << " key pair (public " << pub.key.size() << " B, secret "
              << sec.key.size() << " B)\n";
    return 0;
}

int cmd_share(const Args& a) {
    const fs::path in = a.get("in");
    const fs::path out = a.get("out");
    mss::ImageData img;
    Bytes data = read_file(in);
    if (a.has("raw")) {
        unsigned w, h, f, s, b, pl = 0;
        const std::string g = a.get("raw");
        int k = std::sscanf(g.c_str(), "%ux%ux%u:%u:%u:%u", &w, &h, &f, &s, &b, &pl);
        if (k < 5) throw std::runtime_error("--raw must be WxHxFRAMES:SAMPLES:BITS[:PLANAR]");
        img.width = w;
        img.height = h;
        img.frames = f;
        img.samples = static_cast<uint8_t>(s);
        img.bits_allocated = static_cast<uint8_t>(b);
        img.planar = static_cast<uint8_t>(pl);
        img.pixels = std::move(data);
        if (img.pixels.size() != img.expected_pixel_bytes())
            throw std::runtime_error("file size does not match --raw geometry");
    } else {
        img.metadata = std::move(data);
    }
    mss::ShareParams p;
    p.id = a.get("id", in.filename().string());
    p.t = static_cast<unsigned>(std::stoul(a.get("t")));
    p.n = static_cast<unsigned>(std::stoul(a.get("n")));
    p.codec.codec = mss::codec_from_string(a.get("codec", "jpegls"));
    p.pad = a.get("pad", "none");
    p.threads = static_cast<unsigned>(std::stoul(a.get("threads", "1")));
    const auto sk = mss::parse_key(read_file(a.get("sec")), true);

    auto r = mss::share_image(img, p, sk);
    fs::create_directories(out);
    for (size_t j = 0; j < r.shares.size(); ++j) {
        char name[32];
        std::snprintf(name, sizeof name, "share_%03zu.mss", j + 1);
        write_file(out / name, r.shares[j]);
    }
    write_file(out / "list.msl", r.signed_list);
    std::fprintf(stderr,
                 "shared %s: codec %s, |Z| = %zu B, |Y| = %zu B, %zu shares of %zu B, "
                 "signed list %zu B (kernel %s)\n",
                 in.string().c_str(), mss::codec_name(r.compress_info.codec_used).c_str(), r.z_len,
                 r.y_len, r.shares.size(), r.shares[0].size(), r.signed_list.size(),
                 mss::gf256::kernel_name());
    print_timings(r.timings);
    return 0;
}

int cmd_reconstruct(const Args& a) {
    const auto pk = mss::parse_key(read_file(a.get("pub")), false);
    const Bytes list = read_file(a.get("list"));
    std::vector<Bytes> shares;
    for (const auto& s : a.pos) shares.push_back(read_file(s));
    auto r = mss::reconstruct_image(shares, list, pk,
                                    static_cast<unsigned>(std::stoul(a.get("threads", "1"))));
    for (const auto& rej : r.report.rejected)
        std::fprintf(stderr, "REJECTED %s (claims j=%d): %s\n", a.pos[rej.position].c_str(),
                     rej.claimed_index, rej.reason.c_str());
    if (!r.image) {
        std::fprintf(stderr, "reconstruction failed: %s\n", r.report.error.c_str());
        return 1;
    }
    // Raw images come back as pixels, opaque files as metadata.
    write_file(a.get("out"), r.image->pixels.empty() ? r.image->metadata : r.image->pixels);
    std::fprintf(stderr, "reconstructed from shares");
    for (int j : r.report.used) std::fprintf(stderr, " %d", j);
    std::fprintf(stderr, "\n");
    print_timings(r.report.timings);
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) return usage();
    const std::string cmd = argv[1];
    try {
        const Args a = parse(argc, argv, 2);
        if (cmd == "keygen") return cmd_keygen(a);
        if (cmd == "share") return cmd_share(a);
        if (cmd == "reconstruct") return cmd_reconstruct(a);
        if (cmd == "algs") {
            for (const auto& s : mss::crypto::available_sig_algs()) std::cout << s << "\n";
            return 0;
        }
        return usage();
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
}
