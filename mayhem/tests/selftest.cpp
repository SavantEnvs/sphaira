// Known-answer tests for the sphaira container parsers the fuzz targets cover (NSP/PFS0, XCI/HFS0,
// RomFS). Each test builds a well-formed image in memory, parses it with sphaira's own code and
// checks the exact names / offsets / sizes it reports. Prints one "PASS <name>" or
// "FAIL <name>: <why>" line per test; mayhem/test.sh turns those into the CTRF report.
#include "../harnesses/mem_source.hpp"
#include "defines.hpp"
#include "utils/devoptab_romfs.hpp"
#include "yati/container/nsp.hpp"
#include "yati/container/xci.hpp"
#include "yati/nx/ncz.hpp"

#include <memory>
#include <zstd.h>

#include <climits>
#include <cstdio>
#include <cstring>
#include <string>
#include <sys/stat.h>
#include <vector>

using namespace sphaira;
using namespace sphaira::yati::container;

static int g_failed = 0;

#define CHECK(name, cond) do { if (!(cond)) { std::printf("FAIL %s: %s (line %d)\n", name, #cond, __LINE__); g_failed++; return; } } while (0)

static void test_nsp_roundtrip() {
    const char* T = "nsp_roundtrip";
    std::vector<CollectionEntry> in{{"0123456789abcdef.nca", 0, 0x100}, {"title.tik", 0, 0x2C0}, {"title.cert", 0, 0x700}};
    s64 total = 0;
    auto hdr = Nsp::Build(in, total);
    CHECK(T, hdr.size() % 0x20 == 0);
    CHECK(T, total == (s64)hdr.size() + 0x100 + 0x2C0 + 0x700);
    std::vector<u8> img(hdr.begin(), hdr.end());
    img.resize(total, 0xAA);

    mayhem::MemSource src{img.data(), img.size()};
    Nsp nsp{&src};
    Collections out;
    CHECK(T, R_SUCCEEDED(nsp.GetCollections(out)));
    CHECK(T, out.size() == 3);
    CHECK(T, nsp.GetDataOffset() == (s64)hdr.size());
    CHECK(T, out[0].name == "0123456789abcdef.nca" && out[0].offset == (s64)hdr.size() && out[0].size == 0x100);
    CHECK(T, out[1].name == "title.tik" && out[1].offset == (s64)hdr.size() + 0x100 && out[1].size == 0x2C0);
    CHECK(T, out[2].name == "title.cert" && out[2].offset == (s64)hdr.size() + 0x3C0 && out[2].size == 0x700);

    // Bounded form: the container is exactly `total` bytes, one byte less must be rejected.
    Collections b;
    CHECK(T, R_SUCCEEDED(nsp.GetCollections(b, 0, total)));
    CHECK(T, R_FAILED(nsp.GetCollections(b, 0, total - 1)));
    std::printf("PASS %s\n", T);
}

static void test_nsp_rejects() {
    const char* T = "nsp_rejects_bad_input";
    std::vector<CollectionEntry> in{{"a.nca", 0, 0x10}};
    s64 total = 0;
    auto img = Nsp::Build(in, total);

    auto bad_magic = img;
    bad_magic[0] = 'X';
    mayhem::MemSource s1{bad_magic.data(), bad_magic.size()};
    Collections c;
    CHECK(T, Nsp{&s1}.GetCollections(c) == Result_NspBadMagic);

    // Truncated header table.
    mayhem::MemSource s2{img.data(), 20};
    CHECK(T, Nsp{&s2}.GetCollections(c) == Result_NspInvalidHeader);

    // Name offset outside the string table.
    auto bad_name = img;
    u32 huge = 0x7FFFFFFF;
    std::memcpy(bad_name.data() + 16 + 16, &huge, 4);
    mayhem::MemSource s3{bad_name.data(), bad_name.size()};
    CHECK(T, Nsp{&s3}.GetCollections(c) == Result_NspInvalidHeader);
    std::printf("PASS %s\n", T);
}

// Writes an HFS0 with the given (name, data_offset, size) entries at `off` in `img`; returns its size.
static size_t put_hfs0(std::vector<u8>& img, size_t off, const std::vector<std::tuple<std::string, u64, u64>>& files) {
    std::string strtab;
    std::vector<Xci::Hfs0FileTableEntry> ft;
    for (auto& [name, doff, dsz] : files) {
        Xci::Hfs0FileTableEntry e{};
        e.data_offset = doff;
        e.data_size = dsz;
        e.name_offset = strtab.size();
        ft.push_back(e);
        strtab += name;
        strtab.push_back('\0');
    }
    Xci::Hfs0Header h{0x30534648, (u32)files.size(), (u32)strtab.size(), 0};
    size_t len = sizeof(h) + ft.size() * sizeof(Xci::Hfs0FileTableEntry) + strtab.size();
    if (img.size() < off + len) img.resize(off + len);
    std::memcpy(img.data() + off, &h, sizeof(h));
    std::memcpy(img.data() + off + sizeof(h), ft.data(), ft.size() * sizeof(Xci::Hfs0FileTableEntry));
    std::memcpy(img.data() + off + sizeof(h) + ft.size() * sizeof(Xci::Hfs0FileTableEntry), strtab.data(), strtab.size());
    return len;
}

static void test_xci(size_t root_off, const char* T) {
    std::vector<u8> img(root_off, 0);
    // root: "update" at +0 (empty hfs0), "secure" at +0x200
    size_t root_len = put_hfs0(img, root_off, {{"update", 0, 0x200}, {"secure", 0x200, 0x1000}});
    size_t root_data = root_off + root_len;
    put_hfs0(img, root_data, {});
    size_t sec = root_data + 0x200;
    size_t sec_len = put_hfs0(img, sec, {{"aa.nca", 0, 0x400}, {"bb.cnmt.nca", 0x400, 0x80}});
    img.resize(sec + sec_len + 0x480, 0);

    mayhem::MemSource src{img.data(), img.size()};
    Xci xci{&src};
    Xci::Root root;
    CHECK(T, R_SUCCEEDED(xci.GetRoot(root)));
    CHECK(T, root.hfs0_offset == (s64)root_off);
    CHECK(T, root.partitions.size() == 2);
    CHECK(T, root.partitions[0].name == "update" && root.partitions[0].collections.empty());
    CHECK(T, root.partitions[1].name == "secure" && root.partitions[1].hfs0_offset == (s64)sec);
    CHECK(T, root.hfs0.GetHfs0Data() == std::vector<u8>(img.begin() + root_off, img.begin() + root_off + root_len));

    Xci xci2{&src};
    Collections c;
    CHECK(T, R_SUCCEEDED(xci2.GetCollections(c)));
    CHECK(T, c.size() == 2);
    CHECK(T, c[0].name == "aa.nca" && c[0].offset == (s64)(sec + sec_len) && c[0].size == 0x400);
    CHECK(T, c[1].name == "bb.cnmt.nca" && c[1].offset == (s64)(sec + sec_len + 0x400) && c[1].size == 0x80);

    std::vector<u8> junk(0x11000, 0);
    mayhem::MemSource js{junk.data(), junk.size()};
    Collections jc;
    CHECK(T, Xci{&js}.GetCollections(jc) == Result_XciBadMagic);
    std::printf("PASS %s\n", T);
}

static void put_u32(std::vector<u8>& v, size_t off, u32 x) { std::memcpy(v.data() + off, &x, 4); }
static void put_u64(std::vector<u8>& v, size_t off, u64 x) { std::memcpy(v.data() + off, &x, 8); }

static void test_romfs() {
    const char* T = "romfs_lookup_and_list";
    using namespace sphaira::devoptab::romfs;
    // dir table: root(0) -> child dir "sub"(0x18+0=0x18), child file "hello.txt"(file 0)
    // sub has child file "deep.bn" (file at 0x2C; entries are 4-byte aligned)
    std::vector<u8> dirs(0x18 + 0x1C, 0);
    put_u32(dirs, 0x00, 0); put_u32(dirs, 0x04, ~0u); put_u32(dirs, 0x08, 0x18); put_u32(dirs, 0x0C, 0);
    put_u32(dirs, 0x10, ~0u); put_u32(dirs, 0x14, 0);
    put_u32(dirs, 0x18, 0); put_u32(dirs, 0x1C, ~0u); put_u32(dirs, 0x20, ~0u); put_u32(dirs, 0x24, 0x2C);
    put_u32(dirs, 0x28, ~0u); put_u32(dirs, 0x2C, 3); std::memcpy(dirs.data() + 0x30, "sub", 3);
    std::vector<u8> files(0x2C + 0x28, 0);
    put_u32(files, 0x00, 0); put_u32(files, 0x04, ~0u); put_u64(files, 0x08, 0x10); put_u64(files, 0x10, 5);
    put_u32(files, 0x18, ~0u); put_u32(files, 0x1C, 9); std::memcpy(files.data() + 0x20, "hello.txt", 9);
    put_u32(files, 0x2C, 0x18); put_u32(files, 0x30, ~0u); put_u64(files, 0x34, 0x20); put_u64(files, 0x3C, 7);
    put_u32(files, 0x44, ~0u); put_u32(files, 0x48, 7); std::memcpy(files.data() + 0x4C, "deep.bn", 7);

    std::vector<u8> img(0x200, 0);
    const u64 dir_off = 0x50, file_off = 0x100, data_off = 0x180;
    put_u64(img, 0x00, 0x50);
    put_u64(img, 0x18, dir_off); put_u64(img, 0x20, dirs.size());
    put_u64(img, 0x38, file_off); put_u64(img, 0x40, files.size());
    put_u64(img, 0x48, data_off);
    std::memcpy(img.data() + dir_off, dirs.data(), dirs.size());
    std::memcpy(img.data() + file_off, files.data(), files.size());

    mayhem::MemSource src{img.data(), img.size()};
    RomfsCollection col{};
    CHECK(T, R_SUCCEEDED(LoadRomfsCollection(&src, 0, col)));
    FileEntry fe{};
    CHECK(T, find_file(col, "/hello.txt", fe));
    CHECK(T, fe.offset == data_off + 0x10 && fe.size == 5);
    CHECK(T, find_file(col, "/sub/deep.bn", fe));
    CHECK(T, fe.offset == data_off + 0x20 && fe.size == 7);
    CHECK(T, !find_file(col, "/nope.txt", fe));
    CHECK(T, !find_file(col, "/sub/hello.txt", fe));

    DirEntry d{};
    CHECK(T, find_dir(col, "/", d));
    char name[NAME_MAX];
    struct stat st{};
    std::vector<std::string> names;
    while (dirnext(d, name, &st)) names.emplace_back(name);
    CHECK(T, names.size() == 2 && names[0] == "sub" && names[1] == "hello.txt");
    CHECK(T, find_dir(col, "/sub", d));
    CHECK(T, dirnext(d, name, &st) && std::string(name) == "deep.bn" && st.st_size == 7);
    CHECK(T, !dirnext(d, name, &st));

    put_u64(img, 0x00, 0x40);
    mayhem::MemSource bad{img.data(), img.size()};
    RomfsCollection col2{};
    CHECK(T, R_FAILED(LoadRomfsCollection(&bad, 0, col2)));
    std::printf("PASS %s\n", T);
}

// Builds an NCZ (block mode, 0x4000-byte blocks): block 0 zstd-compressed, block 1 (the last, short
// one) stored raw, then reads the body back through ncz::NczBlockReader and compares bytes.
static void test_ncz() {
    const char* T = "ncz_block_reader";
    std::vector<u8> plain(0x4000 + 0x123);
    for (size_t i = 0; i < plain.size(); i++) plain[i] = (u8)((i * 7) ^ (i >> 5));
    for (size_t i = 0; i < 0x4000; i++) if (i % 64 < 48) plain[i] = 0x5A; // compressible block 0

    std::vector<u8> comp(ZSTD_compressBound(0x4000));
    const size_t csz = ZSTD_compress(comp.data(), comp.size(), plain.data(), 0x4000, 3);
    CHECK(T, !ZSTD_isError(csz) && csz < 0x4000);
    comp.resize(csz);

    std::vector<u8> img(NCZ_NORMAL_SIZE, 0);
    auto app = [&](const void* p, size_t n) { img.insert(img.end(), (const u8*)p, (const u8*)p + n); };
    ncz::Header h{NCZ_SECTION_MAGIC, 1};
    app(&h, sizeof(h));
    ncz::Section sec{};
    sec.offset = NCZ_NORMAL_SIZE; sec.size = plain.size();
    app(&sec, sizeof(sec));
    ncz::BlockHeader bh{};
    bh.magic = NCZ_BLOCK_MAGIC; bh.version = NCZ_BLOCK_VERSION; bh.type = NCZ_BLOCK_TYPE;
    bh.block_size_exponent = 14; bh.total_blocks = 2; bh.decompressed_size = plain.size();
    CHECK(T, R_SUCCEEDED(bh.IsValid()));
    app(&bh, sizeof(bh));
    ncz::Block b0{(u32)csz}, b1{0x123};
    app(&b0, sizeof(b0)); app(&b1, sizeof(b1));
    const u64 data_off = img.size();
    app(comp.data(), comp.size());
    app(plain.data() + 0x4000, 0x123);

    auto src = std::make_shared<mayhem::MemSource>(img.data(), img.size());
    ncz::NczBlockReader r{h, {sec}, bh, {b0, b1}, data_off, src};
    std::vector<u8> out(plain.size());
    u64 got = 0;
    CHECK(T, R_SUCCEEDED(r.Read(out.data(), NCZ_NORMAL_SIZE, out.size(), &got)));
    CHECK(T, got == plain.size());
    CHECK(T, out == plain);
    // Unaligned read spanning both blocks, served partly from the LRU cache.
    std::vector<u8> mid(0x40);
    CHECK(T, R_SUCCEEDED(r.Read(mid.data(), NCZ_NORMAL_SIZE + 0x3FE0, mid.size(), &got)));
    CHECK(T, got == 0x40 && std::memcmp(mid.data(), plain.data() + 0x3FE0, 0x40) == 0);
    // Reads before the NCZ body and past the last block are rejected.
    CHECK(T, R_FAILED(r.Read(mid.data(), 0x100, 0x10, &got)));
    CHECK(T, r.Read(mid.data(), NCZ_NORMAL_SIZE + 0x8000, 0x10, &got) == Result_YatiInvalidNczBlockTotal);
    bh.block_size_exponent = 13;
    CHECK(T, bh.IsValid() == Result_YatiInvalidNczBlockSizeExponent);
    std::printf("PASS %s\n", T);
}

int main() {
    test_nsp_roundtrip();
    test_nsp_rejects();
    test_xci(0xF000, "xci_root_and_secure");
    test_xci(0x10000, "xci_with_key_area");
    test_romfs();
    test_ncz();
    return g_failed ? 1 : 0;
}
