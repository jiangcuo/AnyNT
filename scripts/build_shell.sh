#!/usr/bin/env bash
# Builds pntshell.exe, the desktop's host and taskbar, with zig (which has the Windows headers and
# import libraries). It goes into Windows/System32 of the root filesystem. pntshell64.exe is the same
# for a Windows for x64, where it is called pntshell.exe too.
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

build() {
  local cpu="$1" to="$2"
  "$ZIG" c++ -std=c++20 -target "${cpu}-windows-gnu" -O2 -s -fno-exceptions -fno-rtti -municode -Wl,--subsystem,windows \
    -DUNICODE -D_UNICODE \
    -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type -Wno-pragma-pack \
    -o "$OUT_DIR/pntshell${to}.exe" shell/*.cpp \
    -luser32 -lgdi32 -lshell32 -lole32 -luuid -ladvapi32 -lwindowscodecs \
    -lversion -lcomctl32 -lshlwapi -lsecur32 -lnetapi32
  rm -f "$OUT_DIR/pntshell${to}.pdb"
  echo "[shell] $OUT_DIR/pntshell${to}.exe"
}

build aarch64 "" & a=$!
build x86_64 64 & b=$!
wait "$a" && wait "$b"
