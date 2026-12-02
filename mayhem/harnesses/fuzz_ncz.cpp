// NCZ (block-compressed NCA, from NSZ/XCZ files) reader: the section table, block header, block
// table and the zstd block decompression / LRU cache in ncz::NczBlockReader::Read.
// The header/table parsing below follows sphaira's own NCZ mount, MountNcaInternal()
// (sphaira/source/utils/devoptab_nca.cpp), step for step; the NCA header decryption that precedes
// it there needs console keys and is skipped.
#include "mem_source.hpp"
#include "yati/nx/ncz.hpp"

#include <algorithm>
#include <memory>
#include <vector>

using namespace sphaira;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // The mount reads the NCZ header at 0x4000; the first 0x4000 bytes are the NCA header, which
    // only matters to the key-dependent decryption skipped here. So the input is the file from
    // 0x4000 on (input byte 0 = file offset 0x4000) and the NCA header reads as zeros.
    auto source = std::make_shared<mayhem::MemSource>(data, size, NCZ_NORMAL_SIZE);
    const u64 file_size = source->FileSize();

    ncz::Header ncz_header{};
    if (R_FAILED(source->Read2(&ncz_header, NCZ_NORMAL_SIZE, sizeof(ncz_header))) ||
        ncz_header.magic != NCZ_SECTION_MAGIC) {
        return 0;
    }

    // The section and block tables are allocated by the mount from header counts; a table larger
    // than the file itself cannot be read in full, so stop here instead of allocating it (this is
    // the harness's own allocation, not the reader's).
    s64 ncz_offset = NCZ_SECTION_OFFSET;
    if (file_size < static_cast<u64>(ncz_offset) ||
        ncz_header.total_sections > (file_size - ncz_offset) / sizeof(ncz::Section)) {
        return 0;
    }
    ncz::Sections ncz_sections(ncz_header.total_sections);
    if (R_FAILED(source->Read2(ncz_sections.data(), ncz_offset, ncz_sections.size() * sizeof(ncz::Section)))) {
        return 0;
    }
    ncz_offset += ncz_sections.size() * sizeof(ncz::Section);

    ncz::BlockHeader ncz_block_header{};
    if (R_FAILED(source->Read2(&ncz_block_header, ncz_offset, sizeof(ncz_block_header))) ||
        R_FAILED(ncz_block_header.IsValid())) {
        return 0;
    }
    ncz_offset += sizeof(ncz_block_header);
    if (static_cast<u64>(ncz_offset) > file_size ||
        ncz_block_header.total_blocks > (file_size - ncz_offset) / sizeof(ncz::Block)) {
        return 0;
    }
    ncz::Blocks ncz_blocks(ncz_block_header.total_blocks);
    if (R_FAILED(source->Read2(ncz_blocks.data(), ncz_offset, ncz_blocks.size() * sizeof(ncz::Block)))) {
        return 0;
    }
    ncz_offset += ncz_blocks.size() * sizeof(ncz::Block);

    ncz::NczBlockReader reader{ncz_header, ncz_sections, ncz_block_header, ncz_blocks, static_cast<u64>(ncz_offset), source};

    // Read the decompressed body the way the NCA reader / romfs mount does: sequential chunks from
    // 0x4000, then a re-read of the start (exercises the LRU cache).
    std::vector<u8> buf(0x10000);
    const u64 total = std::min<u64>(ncz_block_header.decompressed_size, 4 * 1024 * 1024);
    for (u64 off = 0; off < total; off += buf.size()) {
        u64 got = 0;
        const s64 n = static_cast<s64>(std::min<u64>(buf.size(), total - off));
        if (R_FAILED(reader.Read(buf.data(), NCZ_NORMAL_SIZE + off, n, &got))) {
            break;
        }
    }
    u64 got = 0;
    reader.Read(buf.data(), NCZ_NORMAL_SIZE + 1, 0x100, &got);
    return 0;
}
