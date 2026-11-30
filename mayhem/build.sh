#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# bmv2 builds with CMake. Both builds use upstream's own CMake with the network-facing / optional
# subsystems off (Thrift RPC, nanomsg, targets, dlopen modules): the harnesses drive the libbmsim core
# directly. Build dirs live under build/ (gitignored upstream, so `git clean -ffdX` removes them).
CMAKE_OPTS=(-DWITH_THRIFT=OFF -DWITH_NANOMSG=OFF -DWITH_TARGETS=OFF -DENABLE_MODULES=OFF
            -DENABLE_CCACHE=OFF -DENABLE_LOGGING_MACROS=OFF -DBUILD_TESTING=OFF)
# Fixed configs for fuzz_packet. tests/testdata/unions_e2e_options_{bos,count}.json are left out on
# purpose: their parser's `lookahead` select key reads past the end of any 0/1-byte packet
# (ParseSwitchKeyBuilder -> extract::generic_extract, src/bm_sim/parser.cpp:212, a heap-buffer-overflow),
# so with them every fuzz_packet run dies on its first mutation. fuzz_config_packet still seeds them.
CONFIGS=(tests/testdata/header_stack.json tests/testdata/parse_vset.json
         tests/testdata/pvs_struct_2.json tests/testdata/runtime_iface.json
         tests/testdata/one_header.json)
# Fixed configs for fuzz_runtime_tables: upstream test programs whose tables cover exact, lpm, ternary
# and optional keys, direct counters / meters, an indirect_ws (action selector) table, parse value
# sets (parse_vset.json) and register / meter / counter arrays (runtime_iface.json). Append new
# configs at the end: byte 0 of the seeds indexes this list.
RT_CONFIGS=(targets/simple_switch_grpc/tests/testdata/simple_router.json
            targets/simple_switch_grpc/tests/testdata/ternary.json
            targets/simple_switch_grpc/tests/testdata/optional.json
            targets/simple_switch_grpc/tests/testdata/action_profile.json
            targets/simple_switch_grpc/tests/testdata/counter.json
            targets/simple_switch_grpc/tests/testdata/meter.json
            tests/testdata/serialize.json tests/testdata/parse_vset.json
            tests/testdata/runtime_iface.json)

# 1) Sanitized + coverage-instrumented libbmsim (the fuzzed code), DWARF 3.
FUZZ_CFLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
[ -n "$SANITIZER_FLAGS" ] || FUZZ_CFLAGS="-fsanitize=fuzzer-no-link $DEBUG_FLAGS"
cmake -S . -B build/fuzz "${CMAKE_OPTS[@]}" -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_C_FLAGS="$FUZZ_CFLAGS" -DCMAKE_CXX_FLAGS="$FUZZ_CFLAGS" \
      -DCMAKE_C_FLAGS_RELWITHDEBINFO="-O1" -DCMAKE_CXX_FLAGS_RELWITHDEBINFO="-O1"
cmake --build build/fuzz -j"$MAYHEM_JOBS" --target bmsim bmi

BMSIM_OBJS=$(find build/fuzz/src/bm_sim/CMakeFiles/bmsim.dir build/fuzz/src/BMI/CMakeFiles/bmi.dir -name '*.o' | sort)
INC=(-DWP4_16_STACKS -Iinclude -Ibuild/fuzz/include -Ithird_party/spdlog -Isrc/bm_sim -isystem /usr/include/jsoncpp
     -Ibuild/fuzz/mayhem -Imayhem/harnesses)
LIBS=(-lgmp -lpcap -lxxhash -ljsoncpp -lboost_program_options -lpthread -latomic)

# 2) Harnesses: libFuzzer binary + standalone reproducer each.
mkdir -p build/fuzz/mayhem
python3 mayhem/gen_configs.py build/fuzz/mayhem/embedded_configs.h "${CONFIGS[@]}"
python3 mayhem/gen_configs.py build/fuzz/mayhem/runtime_configs.h "${RT_CONFIGS[@]}"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o build/fuzz/mayhem/standalone_main.o
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o build/fuzz/mayhem/lsan_off.o
# Upstream's test primitives (modify_field, drop, count, register_write, ...) so the configs that
# upstream's own tests load also load here.
$CXX -std=c++17 $FUZZ_CFLAGS -O1 "${INC[@]}" -c tests/primitives.cpp -o build/fuzz/mayhem/primitives.o
for h in fuzz_p4objects fuzz_packet fuzz_config_packet fuzz_runtime_tables; do
  $CXX -std=c++17 $FUZZ_CFLAGS -O1 "${INC[@]}" -c "mayhem/harnesses/$h.cpp" -o "build/fuzz/mayhem/$h.o"
  COMMON=(build/fuzz/mayhem/$h.o build/fuzz/mayhem/primitives.o build/fuzz/mayhem/lsan_off.o $BMSIM_OBJS "${LIBS[@]}")
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "${COMMON[@]}" -o "/mayhem/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link build/fuzz/mayhem/standalone_main.o "${COMMON[@]}" -o "/mayhem/$h-standalone"
done

# 3) Upstream's gtest suite (normal flags) for mayhem/test.sh. Upstream only wires tests/ when Thrift,
#    nanomsg AND targets are all on; the tests below need none of them, so they are compiled here
#    against the same libbmsim objects, the bundled gtest/gmock, and upstream's tests/{main,
#    primitives,bmi_stubs} support files.
cmake -S . -B build/test "${CMAKE_OPTS[@]}" -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build build/test -j"$MAYHEM_JOBS" --target bmsim bmi gtest gmock
mkdir -p build/test/mayhem
TEST_OBJS=$(find build/test/src/bm_sim/CMakeFiles/bmsim.dir -name '*.o' | sort)
TINC=(-DWP4_16_STACKS -DTESTDATADIR="\"$SRC/tests/testdata\"" -Iinclude -Ibuild/test/include -Ithird_party/spdlog
      -Isrc/bm_sim -Isrc/BMI -Itests -isystem /usr/include/jsoncpp -isystem third_party/gtest/include
      -isystem third_party/gmock/include)
: "${BM_TESTS:=test_actions test_calculations test_checksums test_conditionals test_control_flow
  test_core_primitives test_counters test_data test_enums test_expressions test_extern test_fields
  test_handle_mgr test_header_stacks test_header_unions test_headers test_meters test_p4objects
  test_packet test_parser test_phv test_stateful test_tables}"
TSRC="tests/main.cpp tests/primitives.cpp"
for t in $BM_TESTS; do TSRC="$TSRC tests/$t.cpp"; done
printf '%s\n' $TSRC | xargs -P"$MAYHEM_JOBS" -I{} sh -c \
  'o=build/test/mayhem/$(echo "$1" | tr / _).o; [ "$o" -nt "$1" ] || '"$CXX"' -std=c++17 -O1 '"$COVERAGE_FLAGS"' -Wno-overloaded-virtual '"$(printf '%q ' "${TINC[@]}")"' -c "$1" -o "$o"' _ {}
# BMI port-manager stubs (upstream tests/bmi_stubs.c) replace libbmi in the test binary.
$CC -O1 $COVERAGE_FLAGS -Isrc/BMI -Iinclude -c tests/bmi_stubs.c -o build/test/mayhem/bmi_stubs.o
GTEST_LIBS=$(find build/test/third_party -name 'libgtest*.a' -o -name 'libgmock*.a' | grep -v main | sort)
$CXX $COVERAGE_FLAGS build/test/mayhem/*.o $TEST_OBJS $GTEST_LIBS "${LIBS[@]}" -o build/test/mayhem/bm_tests
echo "build.sh: done"
