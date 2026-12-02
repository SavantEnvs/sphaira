// NSP (PFS0) container parser: sphaira installs and mounts NSP/NSZ files the user supplies
// (SD card, USB, HTTP), all of which go through yati::container::Nsp::GetCollections.
#include "mem_source.hpp"
#include "yati/container/nsp.hpp"

using namespace sphaira::yati::container;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    mayhem::MemSource src{data, size};

    // Whole-file form used by the installer (yati.cpp) and the nsp mount.
    {
        Nsp nsp{&src};
        Collections c;
        if (R_SUCCEEDED(nsp.GetCollections(c))) {
            // Touch every entry like the installer does when it locates the NCAs/tickets.
            size_t total = 0;
            for (const auto& e : c) {
                total += e.name.size() + (e.offset > 0) + (e.size > 0);
            }
            (void)total;
        }
    }

    // Bounded form (nested PFS0 inside a container of known size), as used for NSPs embedded at an
    // offset. Offset/size come from the input itself.
    if (size >= 16) {
        Nsp nsp{&src};
        Collections c;
        const s64 off = data[0] & 0x3F;
        nsp.GetCollections(c, off, static_cast<s64>(size) - off);
    }
    return 0;
}
