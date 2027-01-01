cmake_minimum_required(VERSION 3.20)
project(pocketnt CXX ASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

file(GLOB POCKETNT_SOURCES CONFIGURE_DEPENDS src/*.cpp src/*.S src/nt/*.cpp src/win32k/*.cpp)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "loongarch64|loong64")
  list(FILTER POCKETNT_SOURCES EXCLUDE REGEX ".*/(trap\\.cpp|enter\\.S)$")
  list(APPEND POCKETNT_SOURCES
    src/arch/x64_common.cpp
    src/arch/la64_box64/trap_box64.cpp)
  set(BOX64_EMBED_DIR "${CMAKE_CURRENT_SOURCE_DIR}/src/arch/la64_box64/box64-embed"
      CACHE PATH "Box64 embedded CPU glue directory")
  set(BOX64_ROOT "" CACHE PATH "Path to patched upstream box64 source tree (builds libbox64_cpu.a in-tree)")
  set(BOX64_CPU_LIB "" CACHE FILEPATH "Path to prebuilt libbox64_cpu.a (optional when BOX64_ROOT is set)")
  if(BOX64_CPU_LIB)
    if(NOT EXISTS "${BOX64_CPU_LIB}")
      message(FATAL_ERROR "BOX64_CPU_LIB does not exist: ${BOX64_CPU_LIB}")
    endif()
    set(ANYNT_BOX64_TARGET "${BOX64_CPU_LIB}")
  elseif(BOX64_ROOT)
    enable_language(C)
    add_subdirectory("${BOX64_EMBED_DIR}" "${CMAKE_BINARY_DIR}/box64-embed")
    set(ANYNT_BOX64_TARGET box64_cpu)
  else()
    message(FATAL_ERROR
      "LoongArch64 build requires Box64 embedded CPU engine. Pass either:\n"
      "  -DBOX64_ROOT=/path/to/patched-box64   (builds libbox64_cpu.a in-tree)\n"
      "  -DBOX64_CPU_LIB=/path/to/libbox64_cpu.a (links prebuilt library)\n"
      "See docs/porting/la64_box64.md for setup instructions.")
  endif()
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64")
  list(FILTER POCKETNT_SOURCES EXCLUDE REGEX ".*/(trap\\.cpp|enter\\.S)$")
  list(APPEND POCKETNT_SOURCES
    src/arch/x64_common.cpp
    src/arch/x64_sud/trap_sud.cpp
    src/arch/x64_sud/enter_sud.S)
elseif(APPLE AND CMAKE_SYSTEM_PROCESSOR MATCHES "arm64|aarch64")
  list(FILTER POCKETNT_SOURCES EXCLUDE REGEX ".*/(trap\\.cpp|enter\\.S)$")
  list(APPEND POCKETNT_SOURCES
    src/arch/darwin_a64jit/a64_translate.cpp
    src/arch/darwin_a64jit/a64_codecache.cpp
    src/arch/darwin_a64jit/a64_runtime.cpp
    src/arch/darwin_a64jit/a64_trampoline.S
    src/arch/darwin_a64jit/trap_darwin_a64jit.cpp)
endif()
add_executable(pocketnt ${POCKETNT_SOURCES})
set_target_properties(pocketnt PROPERTIES OUTPUT_NAME "anynt")
if(NOT ANDROID AND NOT APPLE)
  # Ubuntu 24.04+ / Fedora GCC enable _FORTIFY_SOURCE=2/3 by default, turning siglongjmp() into glibc's
  # __longjmp_chk(), which aborts when jumping off a signal alternate stack (SS_AUTODISARM sigaltstack).
  target_compile_options(pocketnt PRIVATE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)
endif()

if(CMAKE_SYSTEM_PROCESSOR MATCHES "loongarch64|loong64")
  target_include_directories(pocketnt PRIVATE "${BOX64_EMBED_DIR}")
  target_compile_options(pocketnt PRIVATE
    -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -fno-rtti)
  target_link_options(pocketnt PRIVATE -Wl,-z,noexecstack)
  target_link_libraries(pocketnt PRIVATE ${ANYNT_BOX64_TARGET} pthread dl m rt)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64")
  target_compile_options(pocketnt PRIVATE
    -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -fno-rtti -mfsgsbase)
  target_link_options(pocketnt PRIVATE -Wl,-z,noexecstack)
  target_link_libraries(pocketnt PRIVATE pthread dl m rt)
elseif(APPLE AND CMAKE_SYSTEM_PROCESSOR MATCHES "arm64|aarch64")
  find_package(Threads REQUIRED)
  target_compile_definitions(pocketnt PRIVATE POCKETNT_DARWIN_A64JIT=1)
  target_include_directories(pocketnt PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/arch/darwin_a64jit")
  target_compile_options(pocketnt PRIVATE
    -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -fno-rtti)
  target_link_libraries(pocketnt PRIVATE Threads::Threads
    "-framework VideoToolbox" "-framework CoreMedia" "-framework CoreVideo" "-framework CoreFoundation")
else()
  # x18 holds the Windows TEB while Windows code runs; the kernel must never use it.
  target_compile_options(pocketnt PRIVATE -ffixed-x18
    -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -fno-rtti)
  if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_compile_options(pocketnt PRIVATE -fno-sanitize=shadow-call-stack)
  endif()
  # Static, so the only host code the seccomp filter lets through is this binary and the vDSO.
  # Far from where programs are: those that cannot be moved are for 0x400000, where static programs are too.
  if(ANDROID OR CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_link_options(pocketnt PRIVATE -static -Wl,-z,noexecstack -Wl,--image-base=0x1F00000000)
  else()
    target_link_options(pocketnt PRIVATE -static -Wl,-z,noexecstack -Wl,-Ttext-segment=0x1F00000000)
  endif()
  if(NOT ANDROID)
    target_link_libraries(pocketnt PRIVATE pthread dl m rt)
  endif()
endif()

# Makes the root filesystem from an image, in the app and on a computer.
file(GLOB PNTSETUP_SOURCES CONFIGURE_DEPENDS ../setup/*.cpp)
add_executable(pntsetup ${PNTSETUP_SOURCES})
target_compile_options(pntsetup PRIVATE -O2 -Wall -Wextra)
if(ANDROID)
  target_link_options(pntsetup PRIVATE -static)
endif()

# Shared Vulkan ICD bridge components (ring dispatcher, daemon control loop, portable ICD client).
add_library(pntvk_bridge STATIC
  ../driver/vulkan/server_dispatch.cpp
  ../driver/vulkan/daemon_loop.cpp
  ../driver/vulkan/icd_client.cpp)
target_compile_options(pntvk_bridge PRIVATE -Wall -Wextra -Wno-unused-parameter -fno-rtti)

# The process with the phone's Vulkan driver: an ordinary Android program, for Android 13 (Vulkan
# 1.3) and later. On older versions it does not start, and there is only the software adapter.
if(ANDROID)
  file(GLOB PNTGPU_SOURCES CONFIGURE_DEPENDS ../driver/gpu/*.cpp)
  list(FILTER PNTGPU_SOURCES EXCLUDE REGEX "ahb_jni\\.cpp$")
  add_executable(pntgpu ${PNTGPU_SOURCES} ../driver/common/vk_loader.cpp)
  target_compile_options(pntgpu PRIVATE --target=aarch64-linux-android33
    -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers)
  target_link_options(pntgpu PRIVATE --target=aarch64-linux-android33 -static-libstdc++)
  target_link_libraries(pntgpu PRIVATE dl nativewindow)
  # Minimal JNI helper for receiving zero-copy AHardwareBuffer direct-present frames in Java.
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../driver/gpu/ahb_jni.cpp")
    add_library(pntbuf SHARED ../driver/gpu/ahb_jni.cpp)
    target_compile_options(pntbuf PRIVATE --target=aarch64-linux-android28
      -Wall -Wextra -Wno-unused-parameter -fno-rtti -fno-exceptions)
    target_link_options(pntbuf PRIVATE --target=aarch64-linux-android28)
    target_link_libraries(pntbuf PRIVATE android nativewindow)
  endif()
  # The standalone Vulkan ICD daemon for Windows Vulkan programs (driver/vulkan).
  add_executable(pntvk ../driver/vulkan/main.cpp ../driver/vulkan/triangle.cpp ../driver/common/vk_loader.cpp)
  target_compile_options(pntvk PRIVATE --target=aarch64-linux-android33
    -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -fno-rtti)
  target_link_options(pntvk PRIVATE --target=aarch64-linux-android33 -static-libstdc++)
  target_link_libraries(pntvk PRIVATE pntvk_bridge dl)
  # The standalone OpenGL ES 3.x daemon (probe + triangle self-test) for future OpenGL 3+ support.
  add_executable(pntgl ../driver/gl/main.cpp ../driver/gl/glsl_es.cpp)
  target_compile_options(pntgl PRIVATE --target=aarch64-linux-android29
    -Wall -Wextra -Wno-unused-parameter -fno-rtti)
  target_link_options(pntgl PRIVATE --target=aarch64-linux-android29 -static-libstdc++)
  target_link_libraries(pntgl PRIVATE EGL GLESv3)
  # The process with the phone's audio.
  add_executable(pntsound ../driver/sound/main.cpp)
  target_compile_options(pntsound PRIVATE -Wall -Wextra)
  target_link_options(pntsound PRIVATE -static-libstdc++)
  target_link_libraries(pntsound PRIVATE aaudio log)
elseif(UNIX AND NOT APPLE)
  find_package(PkgConfig QUIET)
  find_package(Threads REQUIRED)
  if(PkgConfig_FOUND)
    pkg_check_modules(VULKAN IMPORTED_TARGET vulkan)
    pkg_check_modules(PIPEWIRE IMPORTED_TARGET libpipewire-0.3)
    pkg_check_modules(ALSA IMPORTED_TARGET alsa)
    pkg_check_modules(SDL2 IMPORTED_TARGET sdl2)
  endif()
  if(VULKAN_FOUND)
    file(GLOB PNTGPU_SOURCES CONFIGURE_DEPENDS ../driver/gpu/*.cpp)
    list(FILTER PNTGPU_SOURCES EXCLUDE REGEX "ahb_jni\\.cpp$")
    add_executable(pntgpu ${PNTGPU_SOURCES} ../driver/common/vk_loader.cpp)
    target_include_directories(pntgpu PRIVATE ../driver/gpu ../driver/common)
    target_compile_options(pntgpu PRIVATE -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers)
    target_link_libraries(pntgpu PRIVATE PkgConfig::VULKAN Threads::Threads dl)

    add_executable(pntvk ../driver/vulkan/main.cpp ../driver/vulkan/triangle.cpp ../driver/common/vk_loader.cpp)
    target_include_directories(pntvk PRIVATE ../driver/vulkan ../driver/common)
    target_compile_options(pntvk PRIVATE -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -fno-rtti)
    target_link_libraries(pntvk PRIVATE pntvk_bridge PkgConfig::VULKAN Threads::Threads dl)
  endif()
  if(SDL2_FOUND AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../host/pntview/pntview.cpp")
    add_executable(pntview ../host/pntview/pntview.cpp)
    target_compile_options(pntview PRIVATE -O2 -Wall -Wextra -Wno-unused-parameter)
    target_link_libraries(pntview PRIVATE PkgConfig::SDL2 Threads::Threads)
  endif()
  add_executable(pntsound ../driver/sound/main.cpp)
  target_include_directories(pntsound PRIVATE ../driver/common)
  target_compile_options(pntsound PRIVATE -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers)
  target_link_libraries(pntsound PRIVATE Threads::Threads)
  if(PIPEWIRE_FOUND)
    target_compile_definitions(pntsound PRIVATE PNT_USE_PIPEWIRE=1)
    target_link_libraries(pntsound PRIVATE PkgConfig::PIPEWIRE)
  endif()
  if(ALSA_FOUND)
    target_compile_definitions(pntsound PRIVATE PNT_USE_ALSA=1)
    target_link_libraries(pntsound PRIVATE PkgConfig::ALSA)
  endif()
elseif(APPLE)
  find_package(Threads REQUIRED)
  list(APPEND CMAKE_PREFIX_PATH "/opt/homebrew" "/usr/local")
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(SDL2 IMPORTED_TARGET sdl2)
    pkg_check_modules(VULKAN IMPORTED_TARGET vulkan)
  endif()
  if(VULKAN_FOUND)
    set(ANYNT_VULKAN_TARGET PkgConfig::VULKAN)
  else()
    find_package(Vulkan QUIET)
    if(Vulkan_FOUND)
      set(ANYNT_VULKAN_TARGET Vulkan::Vulkan)
    endif()
  endif()
  if(ANYNT_VULKAN_TARGET)
    file(GLOB PNTGPU_SOURCES CONFIGURE_DEPENDS ../driver/gpu/*.cpp)
    list(FILTER PNTGPU_SOURCES EXCLUDE REGEX "ahb_jni\\.cpp$")
    add_executable(pntgpu ${PNTGPU_SOURCES} ../driver/common/vk_loader.cpp)
    target_include_directories(pntgpu PRIVATE ../driver/gpu ../driver/common)
    target_compile_options(pntgpu PRIVATE -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers)
    target_link_libraries(pntgpu PRIVATE ${ANYNT_VULKAN_TARGET} Threads::Threads)

    add_executable(pntvk ../driver/vulkan/main.cpp ../driver/vulkan/triangle.cpp ../driver/common/vk_loader.cpp)
    target_include_directories(pntvk PRIVATE ../driver/vulkan ../driver/common)
    target_compile_options(pntvk PRIVATE -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -fno-rtti)
    target_link_libraries(pntvk PRIVATE pntvk_bridge ${ANYNT_VULKAN_TARGET} Threads::Threads)
  endif()
  if(SDL2_FOUND AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../host/pntview/pntview.cpp")
    add_executable(pntview ../host/pntview/pntview.cpp)
    target_compile_options(pntview PRIVATE -O2 -Wall -Wextra -Wno-unused-parameter)
    target_link_libraries(pntview PRIVATE PkgConfig::SDL2 Threads::Threads)
  endif()
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../driver/sound/main.cpp")
    add_executable(pntsound ../driver/sound/main.cpp)
    target_include_directories(pntsound PRIVATE ../driver/common)
    target_compile_options(pntsound PRIVATE -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers)
    target_compile_definitions(pntsound PRIVATE PNT_USE_COREAUDIO=1)
    target_link_libraries(pntsound PRIVATE Threads::Threads "-framework AudioToolbox" "-framework CoreAudio")
  endif()
endif()
