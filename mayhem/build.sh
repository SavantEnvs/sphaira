#!/usr/bin/env bash
# mayhem/build.sh — builds sphaira's host-side fuzz targets and the known-answer selftest.
#
# sphaira is a Nintendo Switch homebrew app (devkitA64 + libnx); its own CMake build only
# cross-compiles to aarch64 Horizon and cannot run here. The parsers we fuzz (NSP/PFS0, XCI/HFS0,
# RomFS) are self-contained translation units that only need <switch.h> types, so we compile those
# TUs directly against the host shim in mayhem/shim/ (no network, no FetchContent).
# Re-runnable and air-gapped: it only reads the checkout and writes /mayhem/out + /mayhem binaries.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SRC:=/mayhem}"
SANITIZER_FLAGS="${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${STANDALONE_FUZZ_MAIN:?STANDALONE_FUZZ_MAIN must be set (provided by the base image)}"

cd "$SRC"
S="$SRC/sphaira"
OUT="$SRC/out"          # build dir; upstream .gitignore already ignores `out`
mkdir -p "$OUT/fuzz" "$OUT/test"

INC=(-I"$SRC/mayhem/shim" -I"$S/include")
CXXSTD=(-std=c++23)
# The project sources the targets parse with (the parsers under test).
PARSER_SRCS=(
  "$S/source/yati/container/nsp.cpp"
  "$S/source/yati/container/xci.cpp"
  "$S/source/utils/devoptab_romfs.cpp"
  "$S/source/yati/nx/ncz.cpp"
)

# Per-file UBSan relaxations (ASan and every other UBSan check stay on and halting):
#  - devoptab_romfs.cpp: `alignment`. RomFS dir/file entries are 4-byte aligned by the on-disk format
#    while romfs_file has u64 members, so every real image with >1 file yields a "misaligned address"
#    report on the first lookup. Harmless on the aarch64 console, and it would make the target crash
#    on its seeds instead of fuzzing.
#  - xci.cpp: `nonnull-attribute`. Hfs0::GetHfs0Data memcpy's from an empty std::vector's data()
#    (nullptr, size 0) for any partition with zero files — a valid, common layout.
declare -A EXTRA_FLAGS=(
  [devoptab_romfs]="-fno-sanitize=alignment"
  [xci]="-fno-sanitize=nonnull-attribute"
)

# 1) Sanitized, instrumented objects of the project parsers (+ the no-op logger and LSan-off hook).
FUZZ_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link"
objs=()
for f in "${PARSER_SRCS[@]}"; do
  b="$(basename "${f%.cpp}")"
  o="$OUT/fuzz/$b.o"
  extra=""
  if [ -n "$SANITIZER_FLAGS" ]; then extra="${EXTRA_FLAGS[$b]:-}"; fi
  $CXX $FUZZ_FLAGS $extra "${CXXSTD[@]}" "${INC[@]}" -c "$f" -o "$o"
  objs+=("$o")
done
$CC  $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/shim/log_stub.c" -o "$OUT/fuzz/log_stub.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc"     -o "$OUT/fuzz/lsan_off.o"
$CC  $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN"        -o "$OUT/fuzz/standalone_main.o"
objs+=("$OUT/fuzz/log_stub.o" "$OUT/fuzz/lsan_off.o")

# 2) Each harness twice: libFuzzer binary + standalone reproducer.
for h in fuzz_nsp fuzz_xci fuzz_romfs fuzz_ncz; do
  $CXX $FUZZ_FLAGS "${CXXSTD[@]}" "${INC[@]}" -c "$SRC/mayhem/harnesses/$h.cpp" -o "$OUT/fuzz/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/fuzz/$h.o" "${objs[@]}" -lzstd -o "$SRC/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/fuzz/$h.o" "$OUT/fuzz/standalone_main.o" "${objs[@]}" -lzstd \
      -o "$SRC/$h-standalone"
done

# 3) Known-answer selftest, with normal flags (no sanitizers), run by mayhem/test.sh.
$CC -O1 $COVERAGE_FLAGS -c "$SRC/mayhem/shim/log_stub.c" -o "$OUT/test/log_stub.o"
$CXX -O1 $COVERAGE_FLAGS "${CXXSTD[@]}" "${INC[@]}" \
    "$SRC/mayhem/tests/selftest.cpp" "${PARSER_SRCS[@]}" "$OUT/test/log_stub.o" -lzstd \
    -o "$OUT/test/sphaira_selftest"

echo "build.sh: built fuzz_nsp fuzz_xci fuzz_romfs fuzz_ncz (+ -standalone) and out/test/sphaira_selftest"
