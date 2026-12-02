// RomFS parser used by sphaira's RomFS devoptab (NRO/NCA/XCI mounts): header + dir/file tables,
// path lookup and directory iteration.
#include "mem_source.hpp"
#include "utils/devoptab_romfs.hpp"

#include <climits>
#include <string>
#include <sys/stat.h>

using namespace sphaira::devoptab::romfs;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // Input layout: [u8 path_len][path bytes][romfs image]. The path is what a user browses to
    // inside the mounted RomFS (opendir/stat/open on the devoptab).
    if (size < 1) {
        return -1;
    }
    const size_t path_len = data[0];
    if (size < 1 + path_len) {
        return -1;
    }
    std::string path(reinterpret_cast<const char*>(data + 1), path_len);
    const u8* img = data + 1 + path_len;
    const size_t img_size = size - 1 - path_len;

    mayhem::MemSource src{img, img_size};
    RomfsCollection col{};
    if (R_FAILED(LoadRomfsCollection(&src, 0, col))) {
        return 0;
    }

    // Root listing, as `opendir("romfs:/")` does.
    DirEntry dir{};
    if (find_dir(col, "/", dir)) {
        char name[NAME_MAX];
        struct stat st{};
        while (dirnext(dir, name, &st)) {
        }
    }

    if (!path.empty()) {
        FileEntry fe{};
        find_file(col, path, fe);
        DirEntry d{};
        if (find_dir(col, path, d)) {
            char name[NAME_MAX];
            struct stat st{};
            while (dirnext(d, name, &st)) {
            }
        }
    }
    return 0;
}
