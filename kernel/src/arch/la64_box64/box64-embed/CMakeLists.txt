cmake_minimum_required(VERSION 3.16)
project(box64_cpu C ASM)

set(BOX64_ROOT "" CACHE PATH "Path to patched upstream box64 source tree")
if(NOT BOX64_ROOT OR NOT EXISTS "${BOX64_ROOT}/src/emu/x64run.c")
    message(FATAL_ERROR
        "BOX64_ROOT must point to a box64 source tree patched with "
        "kernel/src/arch/la64_box64/patches/box64-pocketnt-embed.patch "
        "(pass -DBOX64_ROOT=/path/to/box64). See docs/porting/la64_box64.md.")
endif()
option(BOX64_EMBED_BUILD_TESTS "Build standalone test_box64_cpu binary" ON)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_EXTENSIONS ON)

set(BOX64_COMMON_DEFS
    BOX64_EMBED=1
    LA64=1
    DYNAREC=1
    BAD_PKILL=1
    _GNU_SOURCE=1
    _FILE_OFFSET_BITS=64
    SIGINFO_S_SIFIELDS=_sifields
    HAVE_MALLOPT=1
    HAVE_MALLINFO=1
    HAVE_MALLINFO2=1
    HAVE_MALLOC_TRIM=1
    HAVE_EXECINFO_H=1
    USE_BACKTRACE=1
    NOGIT=1
)

set(DYNACACHE_HASH_HEADER "${CMAKE_CURRENT_BINARY_DIR}/dynacache_hashes.h")
if(NOT EXISTS "${BOX64_ROOT}/src/dynacache_hashes.h" AND EXISTS "${BOX64_ROOT}/tools/gen_dynacache_hashes.py")
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    execute_process(
        COMMAND "${Python3_EXECUTABLE}" "${BOX64_ROOT}/tools/gen_dynacache_hashes.py"
            --root "${BOX64_ROOT}"
            --output "${DYNACACHE_HASH_HEADER}"
        RESULT_VARIABLE _box64_hash_rc
    )
    if(NOT _box64_hash_rc EQUAL 0)
        message(FATAL_ERROR "Failed to generate dynacache_hashes.h (exit ${_box64_hash_rc})")
    endif()
endif()

set(BOX64_INCLUDE_DIRS
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_BINARY_DIR}"
    "${BOX64_ROOT}/src/dynarec/la64"
    "${BOX64_ROOT}/src/include"
    "${BOX64_ROOT}/src"
    "${BOX64_ROOT}/src/wrapped/generated"
)

set(BOX64_CFLAGS -pipe -march=loongarch64 -Wno-address-of-packed-member -funwind-tables)
set(BOX64_ASMFLAGS -pipe -march=loongarch64)

set(INTERPRETER_SRC
    "${BOX64_ROOT}/src/emu/x64run.c"
    "${BOX64_ROOT}/src/emu/x64run0f.c"
    "${BOX64_ROOT}/src/emu/x64run66.c"
    "${BOX64_ROOT}/src/emu/x64run660f.c"
    "${BOX64_ROOT}/src/emu/x64run66f20f.c"
    "${BOX64_ROOT}/src/emu/x64run66f30f.c"
    "${BOX64_ROOT}/src/emu/x64run66d9.c"
    "${BOX64_ROOT}/src/emu/x64run66dd.c"
    "${BOX64_ROOT}/src/emu/x64run66f0.c"
    "${BOX64_ROOT}/src/emu/x64rund8.c"
    "${BOX64_ROOT}/src/emu/x64rund9.c"
    "${BOX64_ROOT}/src/emu/x64runda.c"
    "${BOX64_ROOT}/src/emu/x64rundb.c"
    "${BOX64_ROOT}/src/emu/x64rundc.c"
    "${BOX64_ROOT}/src/emu/x64rundd.c"
    "${BOX64_ROOT}/src/emu/x64runde.c"
    "${BOX64_ROOT}/src/emu/x64rundf.c"
    "${BOX64_ROOT}/src/emu/x64runf0.c"
    "${BOX64_ROOT}/src/emu/x64runf20f.c"
    "${BOX64_ROOT}/src/emu/x64runf30f.c"
    "${BOX64_ROOT}/src/emu/x64runavx.c"
    "${BOX64_ROOT}/src/emu/x64runavx0f.c"
    "${BOX64_ROOT}/src/emu/x64runavx0f38.c"
    "${BOX64_ROOT}/src/emu/x64runavx660f.c"
    "${BOX64_ROOT}/src/emu/x64runavxf20f.c"
    "${BOX64_ROOT}/src/emu/x64runavxf30f.c"
    "${BOX64_ROOT}/src/emu/x64runavx660f38.c"
    "${BOX64_ROOT}/src/emu/x64runavx660f3a.c"
    "${BOX64_ROOT}/src/emu/x64runavxf20f38.c"
    "${BOX64_ROOT}/src/emu/x64runavxf30f38.c"
    "${BOX64_ROOT}/src/emu/x64runavxf20f3a.c"
    "${BOX64_ROOT}/src/emu/x64runavxf30f3a.c"
)

set(DYNAREC_PASS_SRC
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_helper.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_native_pass.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_emit_tests.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_emit_math.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_emit_shift.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_emit_logic.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_00.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_00_0.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_00_1.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_00_2.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_00_3.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_0f.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_66.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_660f.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_66f0.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_66f20f.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_66f30f.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_f0.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_f20f.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_f30f.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_avx.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_avx_0f.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_avx_0f38.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_avx_66_0f.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_avx_66_0f38.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_avx_66_0f3a.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_avx_f2_0f.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_avx_f2_0f38.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_avx_f2_0f3a.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_avx_f3_0f.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_avx_f3_0f38.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_d8.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_d9.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_da.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_db.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_dc.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_dd.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_de.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_df.c"
    "${BOX64_ROOT}/src/dynarec/la64/updateflags_la64_pass.c"
    "${BOX64_ROOT}/src/dynarec/dynarec_native_pass.c"
)

set(DYNAREC_ASM_SRC
    "${BOX64_ROOT}/src/dynarec/la64/la64_prolog.S"
    "${BOX64_ROOT}/src/dynarec/la64/la64_epilog.S"
    "${BOX64_ROOT}/src/dynarec/la64/la64_next.S"
    "${BOX64_ROOT}/src/dynarec/la64/la64_lock.S"
)

set(CORE_CPU_SRC
    "${CMAKE_CURRENT_SOURCE_DIR}/box64_cpu.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/box64_stubs.c"
    "${BOX64_ROOT}/src/build_info.c"
    "${BOX64_ROOT}/src/custommem.c"
    "${BOX64_ROOT}/src/dynarec/dynablock.c"
    "${BOX64_ROOT}/src/dynarec/dynarec.c"
    "${BOX64_ROOT}/src/dynarec/dynarec_native.c"
    "${BOX64_ROOT}/src/dynarec/dynarec_native_functions.c"
    "${BOX64_ROOT}/src/dynarec/dynacache_reloc.c"
    "${BOX64_ROOT}/src/dynarec/dynacache_compress.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_functions.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_native.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_arch.c"
    "${BOX64_ROOT}/src/dynarec/la64/la64_printer.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_jmpnext.c"
    "${BOX64_ROOT}/src/dynarec/la64/dynarec_la64_consts.c"
    "${BOX64_ROOT}/src/dynarec/la64/updateflags_la64.c"
    "${BOX64_ROOT}/src/emu/x64compstrings.c"
    "${BOX64_ROOT}/src/emu/x64emu.c"
    "${BOX64_ROOT}/src/emu/x64primop.c"
    "${BOX64_ROOT}/src/emu/x64run_private.c"
    "${BOX64_ROOT}/src/emu/x64shaext.c"
    "${BOX64_ROOT}/src/emu/x64test.c"
    "${BOX64_ROOT}/src/emu/x64trace.c"
    "${BOX64_ROOT}/src/emu/x87emu_private.c"
    "${BOX64_ROOT}/src/libtools/sigtools.c"
    "${BOX64_ROOT}/src/libtools/decopcode.c"
    "${BOX64_ROOT}/src/libtools/hbreak.c"
    "${BOX64_ROOT}/src/os/backtrace.c"
    "${BOX64_ROOT}/src/os/freq_linux.c"
    "${BOX64_ROOT}/src/os/hostext_common.c"
    "${BOX64_ROOT}/src/os/hostext_linux.c"
    "${BOX64_ROOT}/src/os/my_cpuid.c"
    "${BOX64_ROOT}/src/os/perfmap.c"
    "${BOX64_ROOT}/src/os/random_linux.c"
    "${BOX64_ROOT}/src/os/sysinfo.c"
    "${BOX64_ROOT}/src/tools/alternate.c"
    "${BOX64_ROOT}/src/tools/bitutils.c"
    "${BOX64_ROOT}/src/tools/cpumask.c"
    "${BOX64_ROOT}/src/tools/dynacache.c"
    "${BOX64_ROOT}/src/tools/env.c"
    "${BOX64_ROOT}/src/tools/ranges.c"
    "${BOX64_ROOT}/src/tools/rbtree.c"
    "${BOX64_ROOT}/src/tools/tbb.c"
    "${BOX64_ROOT}/src/tools/volatile_fences.c"
)

foreach(STEP_VAL RANGE 3)
    add_library(box64_pass${STEP_VAL} OBJECT ${DYNAREC_PASS_SRC})
    target_compile_definitions(box64_pass${STEP_VAL} PRIVATE ${BOX64_COMMON_DEFS} STEP=${STEP_VAL})
    target_include_directories(box64_pass${STEP_VAL} PRIVATE ${BOX64_INCLUDE_DIRS})
    target_compile_options(box64_pass${STEP_VAL} PRIVATE ${BOX64_CFLAGS})
endforeach()

add_library(box64_test_interp OBJECT ${INTERPRETER_SRC})
target_compile_definitions(box64_test_interp PRIVATE ${BOX64_COMMON_DEFS} TEST_INTERPRETER=1)
target_include_directories(box64_test_interp PRIVATE ${BOX64_INCLUDE_DIRS})
target_compile_options(box64_test_interp PRIVATE ${BOX64_CFLAGS})

add_library(box64_cpu STATIC
    ${CORE_CPU_SRC}
    ${INTERPRETER_SRC}
    ${DYNAREC_ASM_SRC}
    $<TARGET_OBJECTS:box64_pass0>
    $<TARGET_OBJECTS:box64_pass1>
    $<TARGET_OBJECTS:box64_pass2>
    $<TARGET_OBJECTS:box64_pass3>
    $<TARGET_OBJECTS:box64_test_interp>
)

target_compile_definitions(box64_cpu PRIVATE ${BOX64_COMMON_DEFS})
target_include_directories(box64_cpu PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}" PRIVATE ${BOX64_INCLUDE_DIRS})
target_compile_options(box64_cpu PRIVATE $<$<COMPILE_LANGUAGE:C>:${BOX64_CFLAGS}> $<$<COMPILE_LANGUAGE:ASM>:${BOX64_ASMFLAGS}>)
target_link_libraries(box64_cpu PUBLIC m pthread dl rt)

if(BOX64_EMBED_BUILD_TESTS)
    add_executable(test_box64_cpu "${CMAKE_CURRENT_SOURCE_DIR}/test_box64_cpu.c")
    target_link_libraries(test_box64_cpu PRIVATE box64_cpu m pthread dl rt)
endif()
