#!/usr/bin/env bash
#
# mayhem/build.sh — build the libobjc2 fuzz harnesses, their standalone reproducers, the upstream
# test suite and the known-answer oracle. Runs as `mayhem` in /mayhem; re-runnable and offline
# (the one dependency, tsl-robin-map, comes from the apt package robin-map-dev baked into the image,
# so CMake's FetchContent fallback is never taken).
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

# CMake takes the ObjC/ObjC++/asm compilers from the environment (never -DCMAKE_<LANG>_COMPILER:
# a changed -D on a re-run wipes the cache).
export OBJC="$CC" OBJCXX="$CXX" ASM="$CC"

cd "$SRC"
B="$SRC/mayhem/build"
H="$SRC/mayhem/harnesses"
mkdir -p "$B"

# 1) The runtime itself (static libobjc.a), instrumented for fuzzing: sanitizers + SanCov on every
#    language CMake compiles it in (C, C++, ObjC, ObjC++), DWARF 3 everywhere incl. assembly.
#    No CMAKE_BUILD_TYPE, so assertions stay live.
#    UBSan's shift-base check is relaxed for the library only: hash_table.h's hopscotch move-gap does
#    `1 << 31` on an int for every table that fills a 32-slot neighbourhood, which fires within the
#    first hundred executions of any class/selector workload and would mask everything else.
#    The function check is relaxed too: encoding2.c calls every type-walker through one
#    `const char *(*)(const char *, void *)` pointer type by design (parse_struct/parse_array).
FUZZ_FLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS -O1"
LIB_FLAGS="$FUZZ_FLAGS${SANITIZER_FLAGS:+ -fno-sanitize=shift-base,function}"
cmake -S "$SRC" -B "$B/fuzz" -G Ninja \
  -DBUILD_STATIC_LIBOBJC=ON -DBUILD_SHARED_LIBOBJC=OFF -DTESTS=OFF \
  -DCMAKE_C_FLAGS="$LIB_FLAGS" -DCMAKE_CXX_FLAGS="$LIB_FLAGS" \
  -DCMAKE_OBJC_FLAGS="$LIB_FLAGS" -DCMAKE_OBJCXX_FLAGS="$LIB_FLAGS" \
  -DCMAKE_ASM_FLAGS="$DEBUG_FLAGS"
cmake --build "$B/fuzz" -j"$MAYHEM_JOBS"

# 2) Harnesses: libFuzzer binary + standalone reproducer each, with the LSan-off hook.
INC=(-I"$SRC" -I"$B/fuzz" -I"$B/fuzz/objc" -I"$H")
LIBS=("$B/fuzz/libobjc.a" -lstdc++ -lpthread -lm)
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$B/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"
for t in runtime_ops selectors properties type_encoding; do
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -Wno-deprecated-declarations "${INC[@]}" -c "$H/fuzz_$t.c" -o "$B/fuzz_$t.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$B/fuzz_$t.o" "$B/lsan_off.o" "${LIBS[@]}" \
    -o "$SRC/objc_$t"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/standalone_main.o" "$B/fuzz_$t.o" "$B/lsan_off.o" "${LIBS[@]}" \
    -o "$SRC/objc_$t-standalone"
done

# 3) Upstream test suite + oracle, NORMAL flags (no sanitizers), shared libobjc.
cmake -S "$SRC" -B "$B/test" -G Ninja \
  -DTESTS=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS" \
  -DCMAKE_OBJC_FLAGS="$COVERAGE_FLAGS" -DCMAKE_OBJCXX_FLAGS="$COVERAGE_FLAGS"
cmake --build "$B/test" -j"$MAYHEM_JOBS"
$CC -O1 $COVERAGE_FLAGS -Wno-deprecated-declarations -I"$SRC" -I"$B/test" -I"$B/test/objc" \
  "$SRC/mayhem/oracle_selftest.c" -L"$B/test" -lobjc -Wl,-rpath,"$B/test" -o "$B/oracle_selftest"
