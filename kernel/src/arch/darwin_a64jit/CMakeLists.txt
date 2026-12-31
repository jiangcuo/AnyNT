cmake_minimum_required(VERSION 3.20)
project(anynt_a64jit LANGUAGES C CXX ASM)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT APPLE OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "arm64|aarch64")
    message(WARNING "anynt_a64jit targets Apple Silicon macOS (arm64)")
endif()

add_library(anynt_a64jit STATIC
    a64_translate.cpp
    a64_codecache.cpp
    a64_trampoline.S
    a64_runtime.cpp
)

target_include_directories(anynt_a64jit PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
)

target_compile_options(anynt_a64jit PRIVATE
    $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra -Wno-unused-parameter -O2>
    $<$<COMPILE_LANGUAGE:C>:-Wall -Wextra -O2>
)

target_link_libraries(anynt_a64jit PUBLIC
    pthread
)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_a64jit.cpp")
    add_executable(test_a64jit
        tests/test_a64jit.cpp
    )
    target_link_libraries(test_a64jit PRIVATE anynt_a64jit pthread)
    target_compile_options(test_a64jit PRIVATE -Wall -Wextra -Wno-unused-parameter -O2)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/bench_a64jit.cpp")
    add_executable(bench_a64jit
        tests/bench_a64jit.cpp
    )
    target_link_libraries(bench_a64jit PRIVATE anynt_a64jit pthread)
    target_compile_options(bench_a64jit PRIVATE -Wall -Wextra -Wno-unused-parameter -O2)
endif()
