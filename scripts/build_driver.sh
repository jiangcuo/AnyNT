#!/usr/bin/env bash
# Builds Windows guest driver DLLs (pntd3d, pntaudio, pntvk, pntsxs, pntwincredui) for ARM64, x64,
# and x86 using zig (which ships Windows headers and import libraries).
# Works identically on Linux and macOS; set ZIG=/path/to/zig to override the zig binary.
set -euo pipefail
cd "$(dirname "$0")/.."

ZIG="${ZIG:-zig}"
if ! command -v "$ZIG" >/dev/null 2>&1 && [[ ! -x "$ZIG" ]]; then
  echo "zig is not installed (install zig or set ZIG=/path/to/zig)" >&2
  exit 1
fi

OUT_DIR="${OUT_DIR:-${BUILD_DIR:-build}/guest}"
mkdir -p "$OUT_DIR"

# Each is made for three processors: ARM64 (`*.dll`) and x64 (`*64.dll`) go into Windows/System32,
# and x86 (`*32.dll`) go into Windows/SysWOW64 without the `32` suffix.
build() {
  local cpu="$1" to="$2"
  "$ZIG" c++ -target "${cpu}-windows-gnu" -O2 -s -fno-exceptions -fno-rtti -shared \
    -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type -Wno-pragma-pack \
    -o "$OUT_DIR/pntd3d${to}.dll" driver/umd/*.cpp driver/umd/pntd3d.def -luser32 -lntdll
  rm -f "$OUT_DIR/pntd3d${to}.lib" "$OUT_DIR/pntd3d${to}.pdb"
  echo "[driver] $OUT_DIR/pntd3d${to}.dll"

  # pntaudio.dll, the audio library programs find where Windows' own would need a sound card's driver.
  "$ZIG" c++ -target "${cpu}-windows-gnu" -std=c++20 -O2 -s -fno-exceptions -fno-rtti -fms-extensions -shared \
    -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
    -o "$OUT_DIR/pntaudio${to}.dll" driver/audio/*.cpp driver/audio/pntaudio.def -lole32 -luser32
  rm -f "$OUT_DIR/pntaudio${to}.lib" "$OUT_DIR/pntaudio${to}.pdb"
  echo "[driver] $OUT_DIR/pntaudio${to}.dll"

  # pntvk.dll, the Vulkan ICD forwarding calls to the host pntvk daemon.
  "$ZIG" c++ -target "${cpu}-windows-gnu" -std=c++20 -O2 -s -fno-exceptions -fno-rtti -shared \
    -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type \
    -o "$OUT_DIR/pntvk${to}.dll" driver/vulkan/icd_dll.cpp driver/vulkan/icd_client.cpp driver/vulkan/pntvk.def -lgdi32 -lkernel32
  rm -f "$OUT_DIR/pntvk${to}.lib" "$OUT_DIR/pntvk${to}.pdb"
  echo "[driver] $OUT_DIR/pntvk${to}.dll"

  # pntsxs.dll, which keeps the assemblies installers share between programs.
  "$ZIG" c++ -target "${cpu}-windows-gnu" -std=c++20 -O2 -s -fno-exceptions -fno-rtti -shared \
    -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
    -o "$OUT_DIR/pntsxs${to}.dll" driver/sxs/cache.cpp driver/sxs/pntsxs.rc driver/sxs/pntsxs.def -lole32 -lshlwapi -luser32
  rm -f "$OUT_DIR/pntsxs${to}.lib" "$OUT_DIR/pntsxs${to}.pdb"
  echo "[driver] $OUT_DIR/pntsxs${to}.dll"

  # pntwincredui.dll, Win32 credential prompt dialog for mstsc and CredUI callers.
  "$ZIG" c++ -target "${cpu}-windows-gnu" -std=c++20 -O2 -s -fno-exceptions -fno-rtti -shared \
    -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
    -o "$OUT_DIR/pntwincredui${to}.dll" driver/credui/credui.cpp driver/credui/pntwincredui.rc driver/credui/pntwincredui.def \
    -luser32 -lgdi32 -lole32 -lsecur32 -lcomctl32
  rm -f "$OUT_DIR/pntwincredui${to}.lib" "$OUT_DIR/pntwincredui${to}.pdb"
  echo "[driver] $OUT_DIR/pntwincredui${to}.dll"

  # hevcdecoder.dll, Media Foundation H.265/HEVC decoder MFT backed by host VideoToolbox on macOS.
  "$ZIG" c++ -target "${cpu}-windows-gnu" -std=c++20 -O2 -s -fno-exceptions -fno-rtti -shared \
    -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
    -o "$OUT_DIR/hevcdecoder${to}.dll" driver/hevc/hevcdecoder.cpp driver/hevc/hevcdecoder.def \
    -lmfplat -lole32 -lgdi32 -lntdll
  rm -f "$OUT_DIR/hevcdecoder${to}.lib" "$OUT_DIR/hevcdecoder${to}.pdb"
  echo "[driver] $OUT_DIR/hevcdecoder${to}.dll"
}

build aarch64 "" & a=$!
build x86_64 64 & b=$!
build x86 32 & c=$!
wait "$a" && wait "$b" && wait "$c"
