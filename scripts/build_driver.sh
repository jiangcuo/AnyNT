#!/usr/bin/env bash
# Builds Windows guest driver DLLs (pntd3d, pntaudio, pntvk, pntgl, pntsxs, pntui, pntwincredui,
# hevcdecoder) for ARM64, x64, and x86 using zig (and optional llvm-mingw ARM64EC).
# Works identically on Linux and macOS; set ZIG=/path/to/zig to override the zig binary.
set -euo pipefail
cd "$(dirname "$0")/.."

ZIG="${ZIG:-zig}"
if ! command -v "$ZIG" >/dev/null 2>&1 && [[ ! -x "$ZIG" ]]; then
  echo "zig is not installed (install zig or set ZIG=/path/to/zig)" >&2
  exit 1
fi

OUT_DIR="${OUT_DIR:-${BUILD_DIR:-build}/guest}"
mkdir -p "$OUT_DIR/x64"

# For x64 programs on ARM64, the graphics and sound drivers are built as ARM64EC code with llvm-mingw
# when it is installed, so that the translator does not run them; pntui64.dll stays x64 for its naked
# thunks, and a Windows for x64 gets the plain x64 builds from ${OUT_DIR}/x64/.
ec=0
if command -v arm64ec-w64-mingw32-clang++ >/dev/null 2>&1 && command -v arm64ec-w64-mingw32-windres >/dev/null 2>&1; then
  ec=1
elif [ "${POCKETNT_REQUIRE_ARM64EC:-0}" = 1 ] || [ "${POCKETNT_RELEASE:-0}" = 1 ]; then
  echo "arm64ec-w64-mingw32-clang++ is not installed" >&2
  exit 1
else
  echo "[driver] no llvm-mingw: 64-bit drivers built as x64" >&2
fi

# Each is made for three processors: ARM64 (`*.dll`) and x64 (`*64.dll`) go into Windows/System32,
# x86 (`*32.dll`) go into Windows/SysWOW64 without the `32` suffix, and `${OUT_DIR}/x64/` goes into
# Windows/System32 of a Windows for x64.
build() {
  local cpu="$1" dir="$2" to="$3"
  local d3d_rc=()
  [[ -f driver/umd/pntd3d.rc ]] && d3d_rc=(driver/umd/pntd3d.rc)
  "$ZIG" c++ -target "${cpu}-windows-gnu" -O2 -s -fno-exceptions -fno-rtti -shared \
    -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type -Wno-pragma-pack \
    -o "${dir}/pntd3d${to}.dll" driver/umd/*.cpp "${d3d_rc[@]}" driver/umd/pntd3d.def -luser32 -lntdll
  rm -f "${dir}/pntd3d${to}.lib" "${dir}/pntd3d${to}.pdb"
  echo "[driver] ${dir}/pntd3d${to}.dll"

  # pntaudio.dll, the audio library programs find where Windows' own would need a sound card's driver.
  "$ZIG" c++ -target "${cpu}-windows-gnu" -std=c++20 -O2 -s -fno-exceptions -fno-rtti -fms-extensions -shared \
    -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
    -o "${dir}/pntaudio${to}.dll" driver/audio/*.cpp driver/audio/pntaudio.def -lole32 -luser32
  rm -f "${dir}/pntaudio${to}.lib" "${dir}/pntaudio${to}.pdb"
  echo "[driver] ${dir}/pntaudio${to}.dll"

  # pntvk.dll, the Vulkan ICD forwarding calls to the host pntvk daemon.
  "$ZIG" c++ -target "${cpu}-windows-gnu" -std=c++20 -O2 -s -fno-exceptions -fno-rtti -shared \
    -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type \
    -o "${dir}/pntvk${to}.dll" driver/vulkan/icd_dll.cpp driver/vulkan/icd_client.cpp driver/vulkan/pntvk.def \
    -lgdi32 -luser32 -lkernel32
  rm -f "${dir}/pntvk${to}.lib" "${dir}/pntvk${to}.pdb"
  echo "[driver] ${dir}/pntvk${to}.dll"

  # pntgl.dll, the OpenGL 4.3 ICD loaded by Windows' opengl32.dll (backed by D3D11).
  if [[ -f driver/glicd/pntgl.def ]]; then
    "$ZIG" c++ -target "${cpu}-windows-gnu" -std=c++20 -O2 -s -fms-extensions -shared \
      -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type \
      -o "${dir}/pntgl${to}.dll" driver/glicd/*.cpp driver/glicd/pntgl.def -ld3d11 -ldxgi -ld3dcompiler_47 -lgdi32 -luser32
    rm -f "${dir}/pntgl${to}.lib" "${dir}/pntgl${to}.pdb"
    echo "[driver] ${dir}/pntgl${to}.dll"
  fi

  # pntsxs.dll, which keeps the assemblies installers share between programs.
  "$ZIG" c++ -target "${cpu}-windows-gnu" -std=c++20 -O2 -s -fno-exceptions -fno-rtti -shared \
    -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
    -o "${dir}/pntsxs${to}.dll" driver/sxs/cache.cpp driver/sxs/pntsxs.rc driver/sxs/pntsxs.def -lole32 -lshlwapi -luser32
  rm -f "${dir}/pntsxs${to}.lib" "${dir}/pntsxs${to}.pdb"
  echo "[driver] ${dir}/pntsxs${to}.dll"

  # pntui.dll, UIA scroll tracker.
  if [[ -f driver/ui/pntui.def ]]; then
    "$ZIG" c++ -target "${cpu}-windows-gnu" -std=c++20 -O2 -s -fno-exceptions -fno-rtti -fms-extensions -shared \
      -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
      -o "${dir}/pntui${to}.dll" driver/ui/tracker.cpp driver/ui/pntui.def
    rm -f "${dir}/pntui${to}.lib" "${dir}/pntui${to}.pdb"
    echo "[driver] ${dir}/pntui${to}.dll"
  fi

  # pntwincredui.dll, Win32 credential prompt dialog for mstsc and CredUI callers.
  "$ZIG" c++ -target "${cpu}-windows-gnu" -std=c++20 -O2 -s -fno-exceptions -fno-rtti -shared \
    -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
    -o "${dir}/pntwincredui${to}.dll" driver/credui/credui.cpp driver/credui/pntwincredui.rc driver/credui/pntwincredui.def \
    -luser32 -lgdi32 -lole32 -lsecur32 -lcomctl32
  rm -f "${dir}/pntwincredui${to}.lib" "${dir}/pntwincredui${to}.pdb"
  echo "[driver] ${dir}/pntwincredui${to}.dll"

  # hevcdecoder.dll, Media Foundation H.265/HEVC decoder MFT backed by host VideoToolbox on macOS.
  "$ZIG" c++ -target "${cpu}-windows-gnu" -std=c++20 -O2 -s -fno-exceptions -fno-rtti -shared \
    -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
    -o "${dir}/hevcdecoder${to}.dll" driver/hevc/hevcdecoder.cpp driver/hevc/hevcdecoder.def \
    -lmfplat -lole32 -lgdi32 -lntdll
  rm -f "${dir}/hevcdecoder${to}.lib" "${dir}/hevcdecoder${to}.pdb"
  echo "[driver] ${dir}/hevcdecoder${to}.dll"
}

build_ec() {
  local d3d_res=()
  if [[ -f driver/umd/pntd3d.rc ]]; then
    arm64ec-w64-mingw32-windres -O coff driver/umd/pntd3d.rc "$OUT_DIR/pntd3d64.o"
    d3d_res=("$OUT_DIR/pntd3d64.o")
  fi
  arm64ec-w64-mingw32-clang++ -O2 -s -static -mguard=cf -fno-exceptions -fno-rtti -shared \
    -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type -Wno-pragma-pack \
    -o "$OUT_DIR/pntd3d64.dll" driver/umd/*.cpp "${d3d_res[@]}" driver/umd/pntd3d.def -luser32 -lntdll
  rm -f "$OUT_DIR/pntd3d64.o" "$OUT_DIR/pntd3d64.lib" "$OUT_DIR/pntd3d64.pdb"
  echo "[driver] $OUT_DIR/pntd3d64.dll (arm64ec)"

  arm64ec-w64-mingw32-clang++ -std=c++20 -O2 -s -static -mguard=cf -fno-exceptions -fno-rtti -fms-extensions -shared \
    -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
    -o "$OUT_DIR/pntaudio64.dll" driver/audio/*.cpp driver/audio/pntaudio.def -lole32 -luser32 -lksguid -luuid
  rm -f "$OUT_DIR/pntaudio64.lib" "$OUT_DIR/pntaudio64.pdb"
  echo "[driver] $OUT_DIR/pntaudio64.dll (arm64ec)"

  if [[ -f driver/glicd/pntgl.def ]]; then
    arm64ec-w64-mingw32-clang++ -std=c++20 -O2 -s -static -mguard=cf -fms-extensions -shared \
      -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type \
      -o "$OUT_DIR/pntgl64.dll" driver/glicd/*.cpp driver/glicd/pntgl.def -ld3d11 -ldxgi -ld3dcompiler_47 -lgdi32 -luser32
    rm -f "$OUT_DIR/pntgl64.lib" "$OUT_DIR/pntgl64.pdb"
    echo "[driver] $OUT_DIR/pntgl64.dll (arm64ec)"
  fi
}

build aarch64 "$OUT_DIR" "" & a=$!
build x86_64 "$OUT_DIR/x64" "" & b=$!
build x86 "$OUT_DIR" 32 & c=$!
if [ "$ec" = 1 ]; then build_ec & d=$!; fi
wait "$a" && wait "$b" && wait "$c"
[ "$ec" = 0 ] || wait "$d"

for k in pntvk pntsxs pntui pntwincredui hevcdecoder; do
  [[ -f "$OUT_DIR/x64/${k}.dll" ]] && cp "$OUT_DIR/x64/${k}.dll" "$OUT_DIR/${k}64.dll"
done
if [ "$ec" = 0 ]; then
  for k in pntd3d pntaudio pntgl; do
    [[ -f "$OUT_DIR/x64/${k}.dll" ]] && cp "$OUT_DIR/x64/${k}.dll" "$OUT_DIR/${k}64.dll"
  done
fi
if [[ -f driver/vulkan/pntvk.json ]]; then
  install -m 0644 driver/vulkan/pntvk.json "$OUT_DIR/pntvk.json"
  install -m 0644 driver/vulkan/pntvk.json "$OUT_DIR/x64/pntvk.json"
  echo "[driver] $OUT_DIR/pntvk.json"
fi
