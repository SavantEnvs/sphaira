// Host (x86-64 Linux) stand-in for libnx's <switch.h>, used ONLY by the Mayhem fuzz/test build.
// sphaira targets the Nintendo Switch (devkitA64 + libnx); libnx does not compile for the host, so
// this header supplies just the types/macros the parser translation units we fuzz need.
// Type layouts and Result macros are copied from libnx (ISC license, switchbrew/libnx:
// nx/include/switch/types.h, result.h, runtime/devices/romfs_dev.h).
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t s8;
typedef int16_t s16;
typedef int32_t s32;
typedef int64_t s64;
typedef volatile u8 vu8;
typedef volatile u16 vu16;
typedef volatile u32 vu32;
typedef volatile u64 vu64;
typedef u32 Result;

#define BIT(n) (1U << (n))

#define R_SUCCEEDED(res) ((res) == 0)
#define R_FAILED(res) ((res) != 0)
#define R_VALUE(res) ((res) & 0x3FFFFF)
#define R_MODULE(res) ((res) & 0x1FF)
#define R_DESCRIPTION(res) (((res) >> 9) & 0x1FFF)
#define MAKERESULT(module, description) \
    ((((module) & 0x1FF)) | ((description) & 0x1FFF) << 9)

// Synchronisation primitives referenced by defines.hpp's scoped helpers. The fuzzed parsers are
// single-threaded, so these are no-ops on the host.
typedef struct { u32 v; } Mutex;
typedef struct { u32 v; } RMutex;
typedef struct { u32 v; } RwLock;
static inline void mutexLock(Mutex* m) { (void)m; }
static inline void mutexUnlock(Mutex* m) { (void)m; }
static inline void rmutexLock(RMutex* m) { (void)m; }
static inline void rmutexUnlock(RMutex* m) { (void)m; }
static inline void rwlockReadLock(RwLock* l) { (void)l; }
static inline void rwlockReadUnlock(RwLock* l) { (void)l; }
static inline void rwlockWriteLock(RwLock* l) { (void)l; }
static inline void rwlockWriteUnlock(RwLock* l) { (void)l; }

// libnx romfs_dev.h on-disk RomFS structures.
typedef struct {
    u64 headerSize;
    u64 dirHashTableOff;
    u64 dirHashTableSize;
    u64 dirTableOff;
    u64 dirTableSize;
    u64 fileHashTableOff;
    u64 fileHashTableSize;
    u64 fileTableOff;
    u64 fileTableSize;
    u64 fileDataOff;
} romfs_header;

typedef struct {
    u32 parent;
    u32 sibling;
    u32 childDir;
    u32 childFile;
    u32 nextHash;
    u32 nameLen;
    char name[];
} romfs_dir;

typedef struct {
    u32 parent;
    u32 sibling;
    u64 dataOff;
    u64 dataSize;
    u32 nextHash;
    u32 nameLen;
    char name[];
} romfs_file;
