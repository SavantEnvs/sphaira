// XCI (gamecard image) parser: root HFS0 at 0xF000 (or 0x10000 with the key area prepended) and
// each partition's HFS0, as used by sphaira's XCI install and XCI mount.
// Input byte 0 is file offset 0xF000 (HFS0_ROOT_HEADER_OFFSET): the gamecard header area below it
// reads as zeros (xci.cpp never reads it), so a plain image's root HFS0 starts at input offset 0 and a
// key-area image's at input offset 0x1000. Without this every input had to carry 60 KiB of padding.
#include "mem_source.hpp"
#include "yati/container/xci.hpp"

using namespace sphaira::yati::container;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    mayhem::MemSource src{data, size, 0xF000};

    Xci xci{&src};
    Xci::Root root;
    if (R_SUCCEEDED(xci.GetRoot(root))) {
        // The XCI dumper / mount re-serialises the partition headers.
        auto blob = root.hfs0.GetHfs0Data();
        for (const auto& p : root.partitions) {
            auto pb = p.hfs0.GetHfs0Data();
            (void)pb;
        }
        (void)blob;
    }

    Xci xci2{&src};
    Collections c;
    xci2.GetCollections(c);
    return 0;
}
