#!/usr/bin/env bash
# Builds the AnyNT kernel and host daemons:
#   - Default (`android`): Android arm64 with the NDK into `build/android` (from macOS or Linux).
#   - Host mode (`--host` | `host` | `macos`): native host build into `${BUILD_DIR:-build}`.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if [[ "$(uname -s)" == "Darwin" ]]; then
  JOBS="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"
else
  JOBS="$(nproc 2>/dev/null || echo 4)"
fi

MODE="${1:-android}"
case "$MODE" in
  --host|host|macos|darwin|native)
    OUT="${BUILD_DIR:-$ROOT/build}"
    cmake_args=(-S "$ROOT/kernel" -B "$OUT" -DCMAKE_BUILD_TYPE="${BUILD_TYPE:-Release}")
    if command -v ninja >/dev/null 2>&1; then
      cmake_args+=(-G Ninja)
    fi
    if [[ "$(uname -s)" == "Darwin" ]]; then
      BREW_PREFIX=""
      if command -v brew >/dev/null 2>&1; then
        BREW_PREFIX="$(brew --prefix 2>/dev/null || true)"
      fi
      PREFIX_LIST=""
      for p in "$BREW_PREFIX" "/opt/homebrew" "/usr/local"; do
        if [[ -n "$p" && -d "$p" ]]; then
          PREFIX_LIST="${PREFIX_LIST:+${PREFIX_LIST};}${p}"
          for pc in "$p/lib/pkgconfig" "$p/share/pkgconfig"; do
            if [[ -d "$pc" ]]; then
              export PKG_CONFIG_PATH="${PKG_CONFIG_PATH:+${PKG_CONFIG_PATH}:}${pc}"
            fi
          done
        fi
      done
      if [[ -n "$PREFIX_LIST" ]]; then
        cmake_args+=("-DCMAKE_PREFIX_PATH=${PREFIX_LIST}")
      fi
    fi
    cmake "${cmake_args[@]}"
    cmake --build "$OUT" -j"$JOBS"
    built=()
    for b in anynt pntsetup pntview pntgpu pntvk pntsound; do
      [[ -f "$OUT/$b" ]] && built+=("$OUT/$b")
    done
    echo "[kernel] ${built[*]}"
    exit 0
    ;;
  android|--android)
    ;;
  -h|--help)
    sed -n '2,5p' "$0"
    exit 0
    ;;
  *)
    echo "Usage: $0 [android|--host]" >&2
    exit 2
    ;;
esac

NDK="${ANDROID_NDK_HOME:-}"
if [[ -z "$NDK" ]]; then
  NDK="$(ls -d "$HOME"/Library/Android/sdk/ndk/* "$HOME"/Android/Sdk/ndk/* 2>/dev/null | sort -V | tail -1 || true)"
fi
[[ -d "$NDK" ]] || { echo "Set ANDROID_NDK_HOME" >&2; exit 1; }
case "${CPU:-arm64}" in
  arm64) OUT="$ROOT/build/android" ABI=arm64-v8a ;;
  x64)   OUT="$ROOT/build/android-x64" ABI=x86_64 ;;
  *)     echo "CPU is arm64 or x64" >&2; exit 1 ;;
esac
cmake -S "$ROOT/kernel" -B "$OUT" -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="$NDK/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI="$ABI" -DANDROID_PLATFORM=android-29 \
  -DCMAKE_BUILD_TYPE="${BUILD_TYPE:-Release}" >/dev/null
cmake --build "$OUT" -j"$JOBS"
echo "[kernel]" $(ls "$OUT"/anynt "$OUT"/pocketnt "$OUT"/pnt{gpu,vk,sound,setup} 2>/dev/null || true)
