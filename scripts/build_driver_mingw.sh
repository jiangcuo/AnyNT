#!/usr/bin/env bash
# Build AnyNT Windows Guest PE components for Linux x86_64 & LoongArch64 hosts:
#   - 64-bit (${BUILD_DIR}/guest64 -> Windows/System32):
#       pntshell.exe, pntd3d.dll, pntaudio.dll, pntvk.dll, pntgl.dll,
#       pntsxs.dll, pntui.dll, pntwincredui.dll, hevcdecoder.dll, pntvk.json
#   - 32-bit WOW64 (${BUILD_DIR}/guest32 -> Windows/SysWOW64):
#       pntd3d.dll, pntaudio.dll, pntvk.dll, pntgl.dll,
#       pntsxs.dll, pntui.dll, pntwincredui.dll, hevcdecoder.dll, pntvk.json
#
# Uses `zig c++` (matching scripts/build_driver.sh) when available, with automatic
# fallback to Debian/Ubuntu MinGW-w64 POSIX cross-compilers (or set TOOL=zig|mingw).
#
# Environment overrides:
#   BUILD_DIR   Output root directory (default: build)
#   ZIG         Path to zig binary (default: zig)
#   TOOL        Compiler selection: auto | zig | mingw (default: auto)
#
# Usage:
#   scripts/build_driver_mingw.sh [32|64|shell|all] [rootfs_dir]
set -euo pipefail
cd "$(dirname "$0")/.."

MODE="${1:-all}"
ROOTFS="${2:-}"
TOOL="${TOOL:-auto}"
BUILD_DIR="${BUILD_DIR:-build}"
ZIG="${ZIG:-zig}"

has_zig() {
  command -v "$ZIG" >/dev/null 2>&1 || [ -x "$ZIG" ]
}

pick_tool() {
  local bits="$1"
  local prefix="$2"
  if [ "$TOOL" = "mingw" ]; then
    command -v "${prefix}-g++-posix" >/dev/null || { echo "Missing ${prefix}-g++-posix (install g++-mingw-w64)" >&2; exit 1; }
    echo "mingw"
    return
  fi
  if [ "$TOOL" = "zig" ]; then
    has_zig || { echo "Missing zig (install zig or set ZIG=/path/to/zig)" >&2; exit 1; }
    echo "zig"
    return
  fi
  if has_zig; then
    echo "zig"
  elif command -v "${prefix}-g++-posix" >/dev/null 2>&1; then
    echo "mingw"
  else
    echo "Missing zig or ${prefix}-g++-posix (install zig or g++-mingw-w64-x86-64-posix g++-mingw-w64-i686-posix)" >&2
    exit 1
  fi
}

build_shell64() {
  local outdir="${BUILD_DIR}/guest64"
  mkdir -p "$outdir"
  local tool
  tool="$(pick_tool 64 x86_64-w64-mingw32)"

  if [ "$tool" = "mingw" ]; then
    x86_64-w64-mingw32-g++-posix -std=c++20 -O2 -s -fno-exceptions -fno-rtti \
      -static -static-libgcc -static-libstdc++ -municode -mwindows \
      -DUNICODE -D_UNICODE \
      -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type \
      -o "$outdir/pntshell.exe" shell/*.cpp \
      -luser32 -lgdi32 -lshell32 -lole32 -luuid -ladvapi32 -lwindowscodecs \
      -lversion -lcomctl32 -lshlwapi -lsecur32 -lnetapi32
  else
    "$ZIG" c++ -std=c++20 -target x86_64-windows-gnu -O2 -s -fno-exceptions -fno-rtti \
      -municode -Wl,--subsystem,windows -DUNICODE -D_UNICODE \
      -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type -Wno-pragma-pack \
      -o "$outdir/pntshell.exe" shell/*.cpp \
      -luser32 -lgdi32 -lshell32 -lole32 -luuid -ladvapi32 -lwindowscodecs \
      -lversion -lcomctl32 -lshlwapi -lsecur32 -lnetapi32
    rm -f "$outdir/pntshell.pdb"
  fi
  echo "[shell-64] $outdir/pntshell.exe"

  if [ -n "$ROOTFS" ]; then
    mkdir -p "$ROOTFS/Windows/System32"
    cp "$outdir/pntshell.exe" "$ROOTFS/Windows/System32/"
    echo "[shell-64] installed into $ROOTFS/Windows/System32/"
  fi
}

build_arch() {
  local bits="$1"
  local prefix="$2"
  local zig_cpu="$3"
  local outdir="${BUILD_DIR}/guest${bits}"
  mkdir -p "$outdir"

  local tool
  tool="$(pick_tool "$bits" "$prefix")"

  if [ "$tool" = "mingw" ]; then
    local cxx="${prefix}-g++-posix"
    local wr="${prefix}-windres"
    local static_flags="-static -static-libgcc -static-libstdc++"
    local ld_flags=""
    if [ "$bits" = "32" ]; then
      ld_flags="-Wl,--enable-stdcall-fixup -Wl,--kill-at"
    fi
    local common="-O2 -s -fno-exceptions -fno-rtti -shared ${static_flags} ${ld_flags}"
    local common_eh="-O2 -s -shared ${static_flags} ${ld_flags}"

    local d3d_res=()
    if [ -f driver/umd/pntd3d.rc ]; then
      "$wr" driver/umd/pntd3d.rc -O coff -o "$outdir/pntd3d_rc.o"
      d3d_res=("$outdir/pntd3d_rc.o")
    fi
    "$cxx" $common -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type \
      -o "$outdir/pntd3d.dll" driver/umd/*.cpp "${d3d_res[@]}" driver/umd/pntd3d.def -luser32 -lntdll
    echo "[driver-${bits}] $outdir/pntd3d.dll"

    "$cxx" $common -std=c++20 -fms-extensions -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
      -o "$outdir/pntaudio.dll" driver/audio/*.cpp driver/audio/pntaudio.def -lole32 -luser32 -luuid -lksuser
    echo "[driver-${bits}] $outdir/pntaudio.dll"

    "$cxx" $common -std=c++20 -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type \
      -o "$outdir/pntvk.dll" driver/vulkan/icd_dll.cpp driver/vulkan/icd_client.cpp driver/vulkan/pntvk.def \
      -lgdi32 -luser32 -lkernel32
    echo "[driver-${bits}] $outdir/pntvk.dll"

    if [ -f driver/glicd/pntgl.def ]; then
      "$cxx" $common_eh -std=c++20 -fms-extensions -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type \
        -o "$outdir/pntgl.dll" driver/glicd/*.cpp driver/glicd/pntgl.def -ld3d11 -ldxgi -ld3dcompiler_47 -lgdi32 -luser32
      echo "[driver-${bits}] $outdir/pntgl.dll"
    fi

    "$wr" driver/sxs/pntsxs.rc -O coff -o "$outdir/pntsxs_rc.o"
    "$cxx" $common -std=c++20 -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
      -o "$outdir/pntsxs.dll" driver/sxs/cache.cpp "$outdir/pntsxs_rc.o" driver/sxs/pntsxs.def -lole32 -lshlwapi -luser32 -luuid
    echo "[driver-${bits}] $outdir/pntsxs.dll"

    if [ -f driver/ui/pntui.def ]; then
      "$cxx" $common -std=c++20 -fms-extensions -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
        -o "$outdir/pntui.dll" driver/ui/tracker.cpp driver/ui/pntui.def
      echo "[driver-${bits}] $outdir/pntui.dll"
    fi

    "$wr" driver/credui/pntwincredui.rc -O coff -o "$outdir/pntwincredui_rc.o"
    "$cxx" $common -std=c++20 -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
      -o "$outdir/pntwincredui.dll" driver/credui/credui.cpp "$outdir/pntwincredui_rc.o" driver/credui/pntwincredui.def \
      -luser32 -lgdi32 -lole32 -lsecur32 -lcomctl32
    echo "[driver-${bits}] $outdir/pntwincredui.dll"

    "$cxx" $common -std=c++20 -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
      -o "$outdir/hevcdecoder.dll" driver/hevc/hevcdecoder.cpp driver/hevc/hevcdecoder.def \
      -lmfplat -lole32 -lgdi32 -lntdll
    echo "[driver-${bits}] $outdir/hevcdecoder.dll"

    rm -f "$outdir"/*_rc.o
  else
    local common="-target ${zig_cpu}-windows-gnu -O2 -s -fno-exceptions -fno-rtti -shared"
    local d3d_rc=()
    [ -f driver/umd/pntd3d.rc ] && d3d_rc=(driver/umd/pntd3d.rc)

    "$ZIG" c++ $common -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type -Wno-pragma-pack \
      -o "$outdir/pntd3d.dll" driver/umd/*.cpp "${d3d_rc[@]}" driver/umd/pntd3d.def -luser32 -lntdll
    echo "[driver-${bits}] $outdir/pntd3d.dll"

    "$ZIG" c++ $common -std=c++20 -fms-extensions -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
      -o "$outdir/pntaudio.dll" driver/audio/*.cpp driver/audio/pntaudio.def -lole32 -luser32
    echo "[driver-${bits}] $outdir/pntaudio.dll"

    "$ZIG" c++ $common -std=c++20 -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type \
      -o "$outdir/pntvk.dll" driver/vulkan/icd_dll.cpp driver/vulkan/icd_client.cpp driver/vulkan/pntvk.def \
      -lgdi32 -luser32 -lkernel32
    echo "[driver-${bits}] $outdir/pntvk.dll"

    if [ -f driver/glicd/pntgl.def ]; then
      "$ZIG" c++ -target "${zig_cpu}-windows-gnu" -std=c++20 -O2 -s -fms-extensions -shared \
        -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type \
        -o "$outdir/pntgl.dll" driver/glicd/*.cpp driver/glicd/pntgl.def -ld3d11 -ldxgi -ld3dcompiler_47 -lgdi32 -luser32
      echo "[driver-${bits}] $outdir/pntgl.dll"
    fi

    "$ZIG" c++ $common -std=c++20 -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
      -o "$outdir/pntsxs.dll" driver/sxs/cache.cpp driver/sxs/pntsxs.rc driver/sxs/pntsxs.def -lole32 -lshlwapi -luser32
    echo "[driver-${bits}] $outdir/pntsxs.dll"

    if [ -f driver/ui/pntui.def ]; then
      "$ZIG" c++ $common -std=c++20 -fms-extensions -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
        -o "$outdir/pntui.dll" driver/ui/tracker.cpp driver/ui/pntui.def
      echo "[driver-${bits}] $outdir/pntui.dll"
    fi

    "$ZIG" c++ $common -std=c++20 -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
      -o "$outdir/pntwincredui.dll" driver/credui/credui.cpp driver/credui/pntwincredui.rc driver/credui/pntwincredui.def \
      -luser32 -lgdi32 -lole32 -lsecur32 -lcomctl32
    echo "[driver-${bits}] $outdir/pntwincredui.dll"

    "$ZIG" c++ $common -std=c++20 -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
      -o "$outdir/hevcdecoder.dll" driver/hevc/hevcdecoder.cpp driver/hevc/hevcdecoder.def \
      -lmfplat -lole32 -lgdi32 -lntdll
    echo "[driver-${bits}] $outdir/hevcdecoder.dll"

    rm -f "$outdir"/*.lib "$outdir"/*.pdb
  fi

  if [ -f driver/vulkan/pntvk.json ]; then
    install -m 0644 driver/vulkan/pntvk.json "$outdir/pntvk.json"
    echo "[driver-${bits}] $outdir/pntvk.json"
  fi

  if [ -n "$ROOTFS" ]; then
    local sub="System32"
    [ "$bits" = "32" ] && sub="SysWOW64"
    mkdir -p "$ROOTFS/Windows/$sub"
    cp "$outdir"/*.dll "$ROOTFS/Windows/$sub/"
    [ -f "$outdir/pntvk.json" ] && cp "$outdir/pntvk.json" "$ROOTFS/Windows/$sub/"
    echo "[driver-${bits}] installed into $ROOTFS/Windows/$sub/"
  fi
}

case "$MODE" in
  32) build_arch 32 i686-w64-mingw32 x86 ;;
  64)
    build_arch 64 x86_64-w64-mingw32 x86_64
    build_shell64
    ;;
  shell) build_shell64 ;;
  all)
    build_arch 32 i686-w64-mingw32 x86
    build_arch 64 x86_64-w64-mingw32 x86_64
    build_shell64
    ;;
  *)
    echo "Usage: $0 [32|64|shell|all] [rootfs_dir]" >&2
    exit 1
    ;;
esac
