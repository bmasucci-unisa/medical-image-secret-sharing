// Little-endian serialization helpers.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace mss {

class FormatError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class Writer {
public:
    std::vector<uint8_t> buf;

    void u8(uint8_t v) { buf.push_back(v); }
    void u16(uint16_t v) { put_le(v, 2); }
    void u32(uint32_t v) { put_le(v, 4); }
    void u64(uint64_t v) { put_le(v, 8); }
    void raw(const void* p, size_t n) {
        const auto* b = static_cast<const uint8_t*>(p);
        buf.insert(buf.end(), b, b + n);
    }
    void raw(const std::vector<uint8_t>& v) { raw(v.data(), v.size()); }
    void str16(const std::string& s) {  // u16 length + bytes
        if (s.size() > 0xFFFF) throw std::invalid_argument("string too long");
        u16(static_cast<uint16_t>(s.size()));
        raw(s.data(), s.size());
    }
    void blob64(const std::vector<uint8_t>& v) {  // u64 length + bytes
        u64(v.size());
        raw(v);
    }
    // Reserves 8 bytes for a u64 written later with patch_u64.
    size_t reserve_u64() {
        size_t at = buf.size();
        u64(0);
        return at;
    }
    void patch_u64(size_t at, uint64_t v) {
        for (int i = 0; i < 8; ++i) buf[at + i] = static_cast<uint8_t>(v >> (8 * i));
    }

private:
    void put_le(uint64_t v, int n) {
        for (int i = 0; i < n; ++i) buf.push_back(static_cast<uint8_t>(v >> (8 * i)));
    }
};

class Reader {
public:
    Reader(const uint8_t* p, size_t n) : p_(p), n_(n) {}
    explicit Reader(const std::vector<uint8_t>& v) : Reader(v.data(), v.size()) {}

    uint8_t u8() { return static_cast<uint8_t>(get_le(1)); }
    uint16_t u16() { return static_cast<uint16_t>(get_le(2)); }
    uint32_t u32() { return static_cast<uint32_t>(get_le(4)); }
    uint64_t u64() { return get_le(8); }
    const uint8_t* raw(size_t n) {
        need(n);
        const uint8_t* r = p_ + off_;
        off_ += n;
        return r;
    }
    void raw_into(void* dst, size_t n) { std::memcpy(dst, raw(n), n); }
    std::vector<uint8_t> bytes(size_t n) {
        const uint8_t* r = raw(n);
        return std::vector<uint8_t>(r, r + n);
    }
    std::string str16() {
        size_t n = u16();
        const uint8_t* r = raw(n);
        return std::string(reinterpret_cast<const char*>(r), n);
    }
    std::vector<uint8_t> blob64() {
        uint64_t n = u64();
        if (n > remaining()) throw FormatError("truncated data");
        return bytes(static_cast<size_t>(n));
    }
    size_t offset() const { return off_; }
    size_t remaining() const { return n_ - off_; }
    bool done() const { return off_ == n_; }

private:
    void need(size_t n) const {
        if (n > n_ - off_) throw FormatError("truncated data");
    }
    uint64_t get_le(int n) {
        need(static_cast<size_t>(n));
        uint64_t v = 0;
        for (int i = 0; i < n; ++i) v |= static_cast<uint64_t>(p_[off_ + i]) << (8 * i);
        off_ += static_cast<size_t>(n);
        return v;
    }
    const uint8_t* p_;
    size_t n_;
    size_t off_ = 0;
};

}  // namespace mss
