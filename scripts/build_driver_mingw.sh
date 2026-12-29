#!/usr/bin/env bash
# Build AnyNT 32-bit (SysWOW64) and/or 64-bit (System32) guest driver DLLs on Linux
# using Debian/Ubuntu MinGW-w64 POSIX cross-compilers (no Zig required).
#
# Usage:
#   scripts/build_driver_mingw.sh [32|64|all] [rootfs_dir]
set -euo pipefail
cd "$(dirname "$0")/.."

MODE="${1:-all}"
ROOTFS="${2:-}"

build_arch() {
  local bits="$1"
  local prefix="$2"
  local outdir="build/guest${bits}"
  local cxx="${prefix}-g++-posix"
  local wr="${prefix}-windres"

  command -v "$cxx" >/dev/null || { echo "Missing $cxx (install g++-mingw-w64)" >&2; exit 1; }
  mkdir -p "$outdir"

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

  if [ -n "$ROOTFS" ]; then
    local sub="System32"
    [ "$bits" = "32" ] && sub="SysWOW64"
    mkdir -p "$ROOTFS/Windows/$sub"
    cp "$outdir"/*.dll "$ROOTFS/Windows/$sub/"
    echo "[driver-${bits}] installed into $ROOTFS/Windows/$sub/"
  fi
}

case "$MODE" in
  32) build_arch 32 i686-w64-mingw32 ;;
  64) build_arch 64 x86_64-w64-mingw32 ;;
  all)
    build_arch 32 i686-w64-mingw32
    build_arch 64 x86_64-w64-mingw32
    ;;
  *)
    echo "Usage: $0 [32|64|all] [rootfs_dir]" >&2
    exit 1
    ;;
esac
