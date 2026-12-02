// A yati::source::Base over an in-memory buffer, with the semantics of sphaira's file source
// (yati/source/file.cpp -> FsFile::Read): a read past the end is a short read that still succeeds,
// with bytes_read telling how much was copied.
// An optional `base` places the buffer at that file offset: the bytes below it read as zeros. The NCZ
// target uses it so the input starts at the NCZ section (0x4000) instead of carrying a 16 KiB NCA
// header that nothing past the console-key decryption would parse; the XCI target so the input starts
// at the root HFS0 (0xF000) instead of carrying the 60 KiB gamecard header area xci.cpp never reads.
#pragma once

#include "yati/source/base.hpp"
#include <algorithm>
#include <cstring>

namespace mayhem {

struct MemSource final : sphaira::yati::source::Base {
    MemSource(const u8* data, size_t size, u64 base = 0) : m_data{data}, m_size{size}, m_base{base} {}

    // Size of the file this source stands for (base + input).
    u64 FileSize() const { return m_base + m_size; }

    Result Read(void* buf, s64 off, s64 size, u64* bytes_read) override {
        *bytes_read = 0;
        if (off < 0 || size < 0) {
            return 0x1; // any failure Result
        }
        u64 pos = static_cast<u64>(off);
        u64 want = static_cast<u64>(size);
        auto* out = static_cast<u8*>(buf);
        u64 done = 0;
        if (pos < m_base && want) {
            const u64 z = std::min<u64>(want, m_base - pos);
            std::memset(out, 0, z);
            done += z; pos += z; want -= z;
        }
        if (pos >= FileSize()) {
            *bytes_read = done;
            return 0;
        }
        const u64 n = std::min<u64>(want, FileSize() - pos);
        if (n) {
            std::memcpy(out + done, m_data + (pos - m_base), n);
        }
        *bytes_read = done + n;
        return 0;
    }

private:
    const u8* m_data;
    size_t m_size;
    u64 m_base;
};

} // namespace mayhem
