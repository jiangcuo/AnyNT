#!/usr/bin/env bash
# Build AnyNT Windows Guest PE components for Linux x86_64 & LoongArch64 hosts:
#   - 64-bit (build/guest64 -> Windows/System32):
#       pntshell.exe, pntd3d.dll, pntaudio.dll, pntvk.dll, pntsxs.dll, pntwincredui.dll
#   - 32-bit WOW64 (build/guest32 -> Windows/SysWOW64):
#       pntd3d.dll, pntaudio.dll, pntvk.dll, pntsxs.dll, pntwincredui.dll
#
# Uses Debian/Ubuntu MinGW-w64 POSIX cross-compilers by default, with automatic
# fallback to `zig c++` if MinGW is not installed (or set TOOL=zig|mingw).
#
# Usage:
#   scripts/build_driver_mingw.sh [32|64|shell|all] [rootfs_dir]
set -euo pipefail
cd "$(dirname "$0")/.."

MODE="${1:-all}"
ROOTFS="${2:-}"
TOOL="${TOOL:-auto}"

pick_tool() {
  local bits="$1"
  local prefix="$2"
  if [ "$TOOL" = "mingw" ]; then
    command -v "${prefix}-g++-posix" >/dev/null || { echo "Missing ${prefix}-g++-posix (install g++-mingw-w64)" >&2; exit 1; }
    echo "mingw"
    return
  fi
  if [ "$TOOL" = "zig" ]; then
    command -v zig >/dev/null || { echo "Missing zig" >&2; exit 1; }
    echo "zig"
    return
  fi
  if command -v "${prefix}-g++-posix" >/dev/null 2>&1; then
    echo "mingw"
  elif command -v zig >/dev/null 2>&1; then
    echo "zig"
  else
    echo "Missing ${prefix}-g++-posix (install g++-mingw-w64-x86-64-posix g++-mingw-w64-i686-posix) or zig" >&2
    exit 1
  fi
}

build_shell64() {
  local outdir="build/guest64"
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
    zig c++ -std=c++20 -target x86_64-windows-gnu -O2 -s -fno-exceptions -fno-rtti \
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
  local outdir="build/guest${bits}"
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

    "$cxx" $common -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type \
      -o "$outdir/pntd3d.dll" driver/umd/*.cpp driver/umd/pntd3d.def -luser32 -lntdll
    echo "[driver-${bits}] $outdir/pntd3d.dll"

    "$cxx" $common -std=c++20 -fms-extensions -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
      -o "$outdir/pntaudio.dll" driver/audio/*.cpp driver/audio/pntaudio.def -lole32 -luser32 -luuid -lksuser
    echo "[driver-${bits}] $outdir/pntaudio.dll"

    "$cxx" $common -std=c++20 -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type \
      -o "$outdir/pntvk.dll" driver/vulkan/icd_dll.cpp driver/vulkan/icd_client.cpp driver/vulkan/pntvk.def -lgdi32 -lkernel32
    echo "[driver-${bits}] $outdir/pntvk.dll"

    "$wr" driver/sxs/pntsxs.rc -O coff -o "$outdir/pntsxs_rc.o"
    "$cxx" $common -std=c++20 -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
      -o "$outdir/pntsxs.dll" driver/sxs/cache.cpp "$outdir/pntsxs_rc.o" driver/sxs/pntsxs.def -lole32 -lshlwapi -luser32 -luuid
    echo "[driver-${bits}] $outdir/pntsxs.dll"

    "$wr" driver/credui/pntwincredui.rc -O coff -o "$outdir/pntwincredui_rc.o"
    "$cxx" $common -std=c++20 -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
      -o "$outdir/pntwincredui.dll" driver/credui/credui.cpp "$outdir/pntwincredui_rc.o" driver/credui/pntwincredui.def \
      -luser32 -lgdi32 -lole32 -lsecur32 -lcomctl32
    echo "[driver-${bits}] $outdir/pntwincredui.dll"
  else
    local ld_flags=""
    if [ "$bits" = "32" ]; then
      ld_flags="-Wl,--enable-stdcall-fixup -Wl,--kill-at"
    fi
    local common="-target ${zig_cpu}-windows-gnu -O2 -s -fno-exceptions -fno-rtti -shared ${ld_flags}"

    zig c++ $common -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type -Wno-pragma-pack \
      -o "$outdir/pntd3d.dll" driver/umd/*.cpp driver/umd/pntd3d.def -luser32 -lntdll
    echo "[driver-${bits}] $outdir/pntd3d.dll"

    zig c++ $common -std=c++20 -fms-extensions -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
      -o "$outdir/pntaudio.dll" driver/audio/*.cpp driver/audio/pntaudio.def -lole32 -luser32 -luuid -lksuser
    echo "[driver-${bits}] $outdir/pntaudio.dll"

    zig c++ $common -std=c++20 -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type \
      -o "$outdir/pntvk.dll" driver/vulkan/icd_dll.cpp driver/vulkan/icd_client.cpp driver/vulkan/pntvk.def -lgdi32 -lkernel32
    echo "[driver-${bits}] $outdir/pntvk.dll"

    zig c++ $common -std=c++20 -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
      -o "$outdir/pntsxs.dll" driver/sxs/cache.cpp driver/sxs/pntsxs.rc driver/sxs/pntsxs.def -lole32 -lshlwapi -luser32 -luuid
    echo "[driver-${bits}] $outdir/pntsxs.dll"

    zig c++ $common -std=c++20 -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
      -o "$outdir/pntwincredui.dll" driver/credui/credui.cpp driver/credui/pntwincredui.rc driver/credui/pntwincredui.def \
      -luser32 -lgdi32 -lole32 -lsecur32 -lcomctl32
    echo "[driver-${bits}] $outdir/pntwincredui.dll"

    rm -f "$outdir"/*.lib "$outdir"/*.pdb
  fi

  if [ -n "$ROOTFS" ]; then
    local sub="System32"
    [ "$bits" = "32" ] && sub="SysWOW64"
    mkdir -p "$ROOTFS/Windows/$sub"
    cp "$outdir"/*.dll "$ROOTFS/Windows/$sub/"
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
