#!/usr/bin/env bash
# Assemble a complete macOS Apple Silicon (ARM64) portable distribution bundle
# (`.tar.zst` / `.tar.gz` + self-contained `AnyNT Manager.app`) containing ALL components:
#
#   dist/anynt-<ver>-macos-arm64/
#   ├── bin/
#   │   ├── anynt-manager
#   │   └── anyntctl
#   ├── lib/
#   │   ├── libSDL2-2.0.0.dylib
#   │   ├── libvulkan.1.dylib
#   │   └── libMoltenVK.dylib
#   ├── libexec/anynt/
#   │   ├── anynt
#   │   ├── pntsetup
#   │   ├── pntview
#   │   ├── pntgpu        (when built with MoltenVK / Vulkan)
#   │   ├── pntvk         (when built with MoltenVK / Vulkan)
#   │   └── pntsound
#   ├── share/
#   │   ├── anynt/
#   │   │   ├── LICENSE
#   │   │   └── guest/
#   │   │       ├── System32/{pntshell.exe, pnt{d3d,audio,vk,sxs,wincredui}.dll, pnt{d3d,audio,vk,sxs,wincredui}64.dll}
#   │   │       └── SysWOW64/{pntd3d.dll, pntaudio.dll, pntvk.dll, pntsxs.dll, pntwincredui.dll}
#   │   └── vulkan/icd.d/
#   │       └── MoltenVK_icd.json
#   └── AnyNT Manager.app/
#       └── Contents/
#           ├── Info.plist
#           ├── Frameworks/{libSDL2-2.0.0.dylib, libvulkan.1.dylib, libMoltenVK.dylib, ...}
#           ├── MacOS/{anynt-manager, anyntctl}
#           ├── libexec/anynt/{anynt, pntsetup, pntview, pntgpu, pntvk, pntsound}
#           └── Resources/
#               ├── AnyNT.icns (when icon tools succeed) + anynt.svg
#               ├── LICENSE
#               ├── vulkan/icd.d/MoltenVK_icd.json
#               └── guest/{System32/*, SysWOW64/*}
#
# Usage:
#   scripts/package_macos.sh [--version 0.1.0] [--skip-build] [--no-app] [--no-tar] [--require-gpu]
#
# Environment overrides:
#   BUILD_DIR              CMake build dir (default: build)
#   GUEST_DIR              Optional flat Windows guest PE dir (default: ${BUILD_DIR}/guest)
#   MANAGER_DIR            Rust workspace dir (default: manager)
#   DIST_DIR               Output directory (default: dist)
#   ZIG                    Path to zig binary for Windows guest PEs (default: zig)
#   GUEST_FALLBACK_ROOTFS  Optional existing rootfs to source guest PE files if --skip-build is used
#   CODESIGN_IDENTITY      Optional codesign identity for AnyNT Manager.app (default: "-" ad-hoc)
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION=""
SKIP_BUILD=0
BUILD_APP=1
BUILD_TAR=1
REQUIRE_GPU=0

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --no-app) BUILD_APP=0; shift ;;
    --no-tar) BUILD_TAR=0; shift ;;
    --require-gpu) REQUIRE_GPU=1; shift ;;
    -h|--help)
      sed -n '2,39p' "$0"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$VERSION" ]; then
  VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' manager/Cargo.toml | head -n 1)"
  VERSION="${VERSION:-0.1.0}"
fi

BUILD_DIR="${BUILD_DIR:-build}"
GUEST_DIR="${GUEST_DIR:-${BUILD_DIR}/guest}"
MANAGER_DIR="${MANAGER_DIR:-manager}"
DIST_DIR="${DIST_DIR:-dist}"
ZIG="${ZIG:-zig}"

HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"
if [ "$HOST_OS" != "Darwin" ]; then
  echo "[pkg] WARNING: package_macos.sh is intended for macOS (detected ${HOST_OS}/${HOST_ARCH})" >&2
fi
case "$HOST_ARCH" in
  arm64|aarch64) TAR_ARCH="arm64" ;;
  *)             TAR_ARCH="$HOST_ARCH" ;;
esac

if [ "$HOST_OS" = "Darwin" ]; then
  JOBS="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"
else
  JOBS="$(nproc 2>/dev/null || echo 4)"
fi

echo "[pkg] AnyNT v${VERSION} (macos-${TAR_ARCH}, jobs=${JOBS})"

BREW_PREFIX=""
if command -v brew >/dev/null 2>&1; then
  BREW_PREFIX="$(brew --prefix 2>/dev/null || true)"
fi

# 1. Build all three layers unless --skip-build is requested.
if [ "$SKIP_BUILD" -eq 0 ]; then
  echo "[pkg] 1/3 Building C++ host runtime (anynt, pntsetup, pntview, pntgpu, pntvk, pntsound)..."
  PREFIX_LIST=""
  for p in "$BREW_PREFIX" "/opt/homebrew" "/usr/local"; do
    if [ -n "$p" ] && [ -d "$p" ]; then
      PREFIX_LIST="${PREFIX_LIST:+${PREFIX_LIST};}${p}"
      for pc in "$p/lib/pkgconfig" "$p/share/pkgconfig"; do
        if [ -d "$pc" ]; then
          export PKG_CONFIG_PATH="${PKG_CONFIG_PATH:+${PKG_CONFIG_PATH}:}${pc}"
        fi
      done
    fi
  done

  cmake_args=(-S kernel -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Release)
  if command -v ninja >/dev/null 2>&1; then
    cmake_args+=(-G Ninja)
  fi
  if [ -n "$PREFIX_LIST" ]; then
    cmake_args+=("-DCMAKE_PREFIX_PATH=${PREFIX_LIST}")
  fi
  cmake "${cmake_args[@]}"
  cmake --build "$BUILD_DIR" -j"$JOBS"

  echo "[pkg] 2/3 Building Rust manager & CLI (anynt-manager, anyntctl)..."
  (cd "$MANAGER_DIR" && cargo build --release --workspace)

  echo "[pkg] 3/3 Building all 16 Windows Guest PE components (System32 + SysWOW64)..."
  ZIG="$ZIG" BUILD_DIR="$BUILD_DIR" ./scripts/build_driver.sh
  ZIG="$ZIG" BUILD_DIR="$BUILD_DIR" ./scripts/build_shell.sh
fi

# 2. Stage the complete portable macOS ARM64 tree into a fresh directory.
STAGE_NAME="anynt-${VERSION}-macos-${TAR_ARCH}"
STAGE_ROOT="${DIST_DIR}/${STAGE_NAME}"
rm -rf "$STAGE_ROOT"
mkdir -p \
  "$STAGE_ROOT/bin" \
  "$STAGE_ROOT/libexec/anynt" \
  "$STAGE_ROOT/share/anynt/guest/System32" \
  "$STAGE_ROOT/share/anynt/guest/SysWOW64"

require_copy() {
  local src="$1"
  local dst="$2"
  local mode="${3:-0755}"
  if [ ! -f "$src" ]; then
    echo "[pkg] ERROR: missing required component: $src" >&2
    exit 1
  fi
  install -m "$mode" "$src" "$dst"
}

# Rust UI & CLI
require_copy "${MANAGER_DIR}/target/release/anynt-manager" "$STAGE_ROOT/bin/anynt-manager" 0755
require_copy "${MANAGER_DIR}/target/release/anyntctl"      "$STAGE_ROOT/bin/anyntctl"      0755

# Host C++ runtime binaries (core required; pntgpu/pntvk included whenever built)
REQUIRED_HOST_BINS=(anynt pntsetup pntview pntsound)
for bin in "${REQUIRED_HOST_BINS[@]}"; do
  require_copy "${BUILD_DIR}/${bin}" "$STAGE_ROOT/libexec/anynt/${bin}" 0755
done

OPTIONAL_GPU_BINS=(pntgpu pntvk)
for bin in "${OPTIONAL_GPU_BINS[@]}"; do
  if [ -f "${BUILD_DIR}/${bin}" ]; then
    install -m 0755 "${BUILD_DIR}/${bin}" "$STAGE_ROOT/libexec/anynt/${bin}"
  elif [ "$REQUIRE_GPU" -eq 1 ]; then
    echo "[pkg] ERROR: missing required GPU/Vulkan binary: ${BUILD_DIR}/${bin}" >&2
    echo "      Install MoltenVK/Vulkan deps: brew install molten-vk vulkan-loader vulkan-headers" >&2
    exit 1
  else
    echo "[pkg] NOTE: ${BUILD_DIR}/${bin} not built (install molten-vk + vulkan-loader + vulkan-headers for GPU acceleration; WARP fallback active)" >&2
  fi
done

# Helper to locate a Windows Guest PE file in build/guest, build/guest{64,32}, or optional fallback rootfs
copy_guest_pe() {
  local sub="$1"
  local src_name="$2"
  local dst_name="${3:-$2}"
  local primary=""
  if [ "$sub" = "System32" ]; then
    for cand in \
      "${GUEST_DIR}/${src_name}" \
      "${BUILD_DIR}/guest/${src_name}" \
      "build/guest/${src_name}" \
      "${BUILD_DIR}/guest64/${src_name}" \
      "${GUEST_FALLBACK_ROOTFS:-}/Windows/System32/${dst_name}"; do
      if [ -f "$cand" ]; then primary="$cand"; break; fi
    done
  else
    for cand in \
      "${GUEST_DIR}/${src_name}" \
      "${BUILD_DIR}/guest/${src_name}" \
      "build/guest/${src_name}" \
      "${BUILD_DIR}/guest32/${dst_name}" \
      "${GUEST_FALLBACK_ROOTFS:-}/Windows/SysWOW64/${dst_name}"; do
      if [ -f "$cand" ]; then primary="$cand"; break; fi
    done
  fi
  if [ -z "$primary" ]; then
    echo "[pkg] ERROR: missing Windows Guest PE: ${sub}/${dst_name} (src: ${src_name})" >&2
    echo "      Run: ./scripts/build_driver.sh && ./scripts/build_shell.sh" >&2
    exit 1
  fi
  install -m 0644 "$primary" "$STAGE_ROOT/share/anynt/guest/${sub}/${dst_name}"
}

# Windows 11 ARM64: 17 ARM64 + x64 PEs (+ pntvk.json) in System32, 8 x86 PEs (*32.dll -> *.dll) + pntvk.json in SysWOW64
GUEST_ARM64_SYS32=(
  pntshell.exe pntd3d.dll pntaudio.dll pntvk.dll pntgl.dll pntsxs.dll pntui.dll pntwincredui.dll hevcdecoder.dll
  pntd3d64.dll pntaudio64.dll pntvk64.dll pntgl64.dll pntsxs64.dll pntui64.dll pntwincredui64.dll hevcdecoder64.dll
)
for f in "${GUEST_ARM64_SYS32[@]}"; do
  copy_guest_pe System32 "$f" "$f"
done
for base in pntd3d pntaudio pntvk pntgl pntsxs pntui pntwincredui hevcdecoder; do
  copy_guest_pe SysWOW64 "${base}32.dll" "${base}.dll"
done
# Vulkan ICD manifest for Windows vulkan-1.dll (System32 & SysWOW64)
for vk_json in "${GUEST_DIR}/pntvk.json" "${BUILD_DIR}/guest/pntvk.json" "driver/vulkan/pntvk.json"; do
  if [ -f "$vk_json" ]; then
    install -m 0644 "$vk_json" "$STAGE_ROOT/share/anynt/guest/System32/pntvk.json"
    install -m 0644 "$vk_json" "$STAGE_ROOT/share/anynt/guest/SysWOW64/pntvk.json"
    break
  fi
done

require_copy "LICENSE" "$STAGE_ROOT/share/anynt/LICENSE" 0644
require_copy "manager/crates/anynt-manager/ui/icons/logo.svg" "$STAGE_ROOT/share/anynt/anynt.svg" 0644

# 2b. Self-contained macOS dylib & MoltenVK ICD bundling helpers (Bash 3.2 compatible)
find_moltenvk_dylib() {
  local cand
  for cand in \
    "${MOLTENVK_LIB:-}" \
    "${BREW_PREFIX:+${BREW_PREFIX}/opt/molten-vk/lib/libMoltenVK.dylib}" \
    "${BREW_PREFIX:+${BREW_PREFIX}/lib/libMoltenVK.dylib}" \
    "/opt/homebrew/opt/molten-vk/lib/libMoltenVK.dylib" \
    "/opt/homebrew/lib/libMoltenVK.dylib" \
    "/usr/local/opt/molten-vk/lib/libMoltenVK.dylib" \
    "/usr/local/lib/libMoltenVK.dylib"; do
    if [ -n "$cand" ] && [ -f "$cand" ]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

find_vulkan_loader_dylib() {
  local cand
  for cand in \
    "${VULKAN_LOADER_LIB:-}" \
    "${BREW_PREFIX:+${BREW_PREFIX}/opt/vulkan-loader/lib/libvulkan.1.dylib}" \
    "${BREW_PREFIX:+${BREW_PREFIX}/lib/libvulkan.1.dylib}" \
    "/opt/homebrew/opt/vulkan-loader/lib/libvulkan.1.dylib" \
    "/opt/homebrew/lib/libvulkan.1.dylib" \
    "/usr/local/opt/vulkan-loader/lib/libvulkan.1.dylib" \
    "/usr/local/lib/libvulkan.1.dylib"; do
    if [ -n "$cand" ] && [ -f "$cand" ]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

find_moltenvk_api_version() {
  local icd ver=""
  for icd in \
    "${BREW_PREFIX:+${BREW_PREFIX}/etc/vulkan/icd.d/MoltenVK_icd.json}" \
    "/opt/homebrew/etc/vulkan/icd.d/MoltenVK_icd.json" \
    "/opt/homebrew/opt/molten-vk/etc/vulkan/icd.d/MoltenVK_icd.json" \
    "/usr/local/etc/vulkan/icd.d/MoltenVK_icd.json"; do
    if [ -n "$icd" ] && [ -f "$icd" ]; then
      ver="$(sed -n 's/.*"api_version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$icd" | head -n 1)"
      if [ -n "$ver" ]; then
        echo "$ver"
        return 0
      fi
    fi
  done
  echo "1.4.0"
}

write_relocatable_icd_json() {
  local out_json="$1"
  local rel_lib_path="$2"
  local api_ver
  api_ver="$(find_moltenvk_api_version)"
  mkdir -p "$(dirname "$out_json")"
  cat > "$out_json" <<EOF
{
    "file_format_version" : "1.0.0",
    "ICD": {
        "library_path": "${rel_lib_path}",
        "api_version" : "${api_ver}",
        "is_portability_driver" : true
    }
}
EOF
}

ensure_clean_rpath() {
  local target="$1"
  local want_rpath="$2"
  local existing_rpaths rp has_want=0
  existing_rpaths="$(otool -l "$target" | awk '/cmd LC_RPATH/{f=1; next} f && /path /{print $2; f=0}')"
  for rp in $existing_rpaths; do
    case "$rp" in
      /opt/homebrew/*|/usr/local/*)
        install_name_tool -delete_rpath "$rp" "$target" 2>/dev/null || true
        ;;
      "$want_rpath")
        has_want=1
        ;;
    esac
  done
  if [ "$has_want" -eq 0 ]; then
    install_name_tool -add_rpath "$want_rpath" "$target"
  fi
}

resolve_non_system_dep() {
  local dep="$1"
  local lib_dir="$2"
  local base cand
  case "$dep" in
    /System/*|/usr/lib/*|@executable_path/*|@loader_path/*)
      return 1
      ;;
    @rpath/*)
      base="${dep#@rpath/}"
      if [ -f "$lib_dir/$base" ]; then
        echo "$lib_dir/$base"
        return 0
      fi
      for cand in \
        "${BREW_PREFIX:+${BREW_PREFIX}/lib/${base}}" \
        "/opt/homebrew/lib/${base}" \
        "/usr/local/lib/${base}"; do
        if [ -n "$cand" ] && [ -f "$cand" ]; then
          echo "$cand"
          return 0
        fi
      done
      return 1
      ;;
    /*)
      if [ -f "$dep" ]; then
        echo "$dep"
        return 0
      fi
      return 1
      ;;
    *)
      return 1
      ;;
  esac
}

rewrite_macho_deps() {
  local target="$1"
  local lib_dir="$2"
  local added_flag_file="$3"
  local dep src base
  # Skip line 1 (archive/binary header) and for dylibs skip self-id if equal to basename
  while IFS= read -r dep; do
    [ -n "$dep" ] || continue
    case "$dep" in
      /System/*|/usr/lib/*|@executable_path/*|@loader_path/*)
        continue
        ;;
    esac
    base="$(basename "$dep")"
    if [ "$dep" = "@rpath/$base" ] && [ -f "$lib_dir/$base" ]; then
      continue
    fi
    if src="$(resolve_non_system_dep "$dep" "$lib_dir")"; then
      if [ ! -f "$lib_dir/$base" ]; then
        cp -L "$src" "$lib_dir/$base"
        chmod 0755 "$lib_dir/$base"
        install_name_tool -id "@rpath/$base" "$lib_dir/$base"
        ensure_clean_rpath "$lib_dir/$base" "@loader_path"
        echo "1" > "$added_flag_file"
      fi
      if [ "$dep" != "@rpath/$base" ]; then
        install_name_tool -change "$dep" "@rpath/$base" "$target"
      fi
    else
      case "$dep" in
        /opt/homebrew/*|/usr/local/*)
          echo "[pkg] ERROR: cannot locate non-system dylib '$dep' required by $target" >&2
          exit 1
          ;;
      esac
    fi
  done < <(otool -L "$target" | tail -n +2 | awk '{print $1}')
}

bundle_and_sign_tree() {
  local label="$1"
  local lib_dir="$2"
  local icd_json_path="$3"
  local icd_rel_lib_path="$4"
  local bin_dir="$5"
  local bin_rpath="$6"
  local libexec_dir="$7"
  local libexec_rpath="$8"

  if [ "$HOST_OS" != "Darwin" ]; then
    return 0
  fi

  mkdir -p "$lib_dir"
  local flag_file
  flag_file="$(mktemp)"

  # Bundle libvulkan.1.dylib + libMoltenVK.dylib + relocatable MoltenVK_icd.json whenever pntgpu or pntvk is packaged
  # (explicitly bundled because upstream vk_loader.cpp loads libvulkan.1.dylib via dlopen at runtime)
  if [ -f "$libexec_dir/pntgpu" ] || [ -f "$libexec_dir/pntvk" ]; then
    local vk_src=""
    if vk_src="$(find_vulkan_loader_dylib)"; then
      cp -L "$vk_src" "$lib_dir/libvulkan.1.dylib"
      chmod 0755 "$lib_dir/libvulkan.1.dylib"
      install_name_tool -id "@rpath/libvulkan.1.dylib" "$lib_dir/libvulkan.1.dylib"
      ensure_clean_rpath "$lib_dir/libvulkan.1.dylib" "@loader_path"
      echo "1" > "$flag_file"
    elif [ "$REQUIRE_GPU" -eq 1 ]; then
      rm -f "$flag_file"
      echo "[pkg] ERROR: missing libvulkan.1.dylib required for self-contained GPU packaging" >&2
      exit 1
    else
      echo "[pkg] WARNING: libvulkan.1.dylib not found; skipping bundled Vulkan loader for ${label}" >&2
    fi
    local mvk_src=""
    if mvk_src="$(find_moltenvk_dylib)"; then
      cp -L "$mvk_src" "$lib_dir/libMoltenVK.dylib"
      chmod 0755 "$lib_dir/libMoltenVK.dylib"
      install_name_tool -id "@rpath/libMoltenVK.dylib" "$lib_dir/libMoltenVK.dylib"
      ensure_clean_rpath "$lib_dir/libMoltenVK.dylib" "@loader_path"
      write_relocatable_icd_json "$icd_json_path" "$icd_rel_lib_path"
      echo "1" > "$flag_file"
    elif [ "$REQUIRE_GPU" -eq 1 ]; then
      rm -f "$flag_file"
      echo "[pkg] ERROR: missing libMoltenVK.dylib required for self-contained GPU packaging" >&2
      exit 1
    else
      echo "[pkg] WARNING: libMoltenVK.dylib not found; skipping bundled Vulkan ICD for ${label}" >&2
    fi
  fi

  # Rewrite direct dependencies & rpaths on executables
  local f
  for f in "$bin_dir"/*; do
    [ -f "$f" ] || continue
    ensure_clean_rpath "$f" "$bin_rpath"
    rewrite_macho_deps "$f" "$lib_dir" "$flag_file"
  done
  for f in "$libexec_dir"/*; do
    [ -f "$f" ] || continue
    ensure_clean_rpath "$f" "$libexec_rpath"
    rewrite_macho_deps "$f" "$lib_dir" "$flag_file"
  done

  # Fixed-point sweep over all bundled dylibs to pull in & rewrite any transitive non-system deps
  local changed=1
  while [ "$changed" -eq 1 ]; do
    changed=0
    : > "$flag_file"
    for f in "$lib_dir"/*.dylib; do
      [ -f "$f" ] || continue
      rewrite_macho_deps "$f" "$lib_dir" "$flag_file"
    done
    if [ -s "$flag_file" ]; then
      changed=1
    fi
  done
  rm -f "$flag_file"

  # Verify ZERO /opt/homebrew or /usr/local references remain anywhere in this tree
  local leaked=""
  for f in "$lib_dir"/*.dylib "$libexec_dir"/* "$bin_dir"/*; do
    [ -f "$f" ] || continue
    local bad
    bad="$(otool -L "$f" | tail -n +2 | awk '{print $1}' | grep -E '^(/opt/homebrew/|/usr/local/)' || true)"
    if [ -n "$bad" ]; then
      leaked="${leaked}${f}: ${bad}\n"
    fi
  done
  if [ -n "$leaked" ]; then
    echo "[pkg] ERROR: non-portable Homebrew/local dylib references remain in ${label}:" >&2
    printf '%b' "$leaked" >&2
    exit 1
  fi

  # Inside-out ad-hoc code signing (dylibs -> libexec -> bin) without hardened runtime so MAP_JIT stays enabled
  if command -v codesign >/dev/null 2>&1; then
    local sign_id="${CODESIGN_IDENTITY:--}"
    for f in "$lib_dir"/*.dylib "$libexec_dir"/* "$bin_dir"/*; do
      [ -f "$f" ] || continue
      codesign --force --sign "$sign_id" "$f" >/dev/null 2>&1
    done
  fi
}

# Make portable tree self-contained (bin/, libexec/anynt/, lib/, share/vulkan/icd.d/MoltenVK_icd.json)
bundle_and_sign_tree \
  "portable-tree" \
  "$STAGE_ROOT/lib" \
  "$STAGE_ROOT/share/vulkan/icd.d/MoltenVK_icd.json" \
  "../../../lib/libMoltenVK.dylib" \
  "$STAGE_ROOT/bin" \
  "@executable_path/../lib" \
  "$STAGE_ROOT/libexec/anynt" \
  "@executable_path/../../lib"

# 3. Self-contained AnyNT Manager.app bundle (drag-and-drop ready for /Applications)
build_icns() {
  local svg="$1"
  local out_icns="$2"
  command -v sips >/dev/null 2>&1 && command -v iconutil >/dev/null 2>&1 || return 1
  local work
  work="$(mktemp -d)"
  local base_png="$work/base_1024.png"
  if command -v rsvg-convert >/dev/null 2>&1; then
    rsvg-convert -w 1024 -h 1024 "$svg" -o "$base_png" 2>/dev/null || true
  elif command -v qlmanage >/dev/null 2>&1; then
    qlmanage -t -s 1024 -o "$work" "$svg" >/dev/null 2>&1 || true
    local rendered="$work/$(basename "$svg").png"
    [ -f "$rendered" ] && mv "$rendered" "$base_png"
  fi
  if [ ! -f "$base_png" ]; then
    rm -rf "$work"
    return 1
  fi
  local iconset="$work/AnyNT.iconset"
  mkdir -p "$iconset"
  local sz
  for sz in 16 32 128 256 512; do
    sips -z "$sz" "$sz" "$base_png" --out "$iconset/icon_${sz}x${sz}.png" >/dev/null 2>&1 || true
    local sz2=$((sz * 2))
    sips -z "$sz2" "$sz2" "$base_png" --out "$iconset/icon_${sz}x${sz}@2x.png" >/dev/null 2>&1 || true
  done
  if iconutil -c icns "$iconset" -o "$out_icns" >/dev/null 2>&1 && [ -f "$out_icns" ]; then
    rm -rf "$work"
    return 0
  fi
  rm -rf "$work"
  return 1
}

if [ "$BUILD_APP" -eq 1 ]; then
  APP_DIR="${STAGE_ROOT}/AnyNT Manager.app"
  APP_CONTENTS="${APP_DIR}/Contents"
  mkdir -p \
    "$APP_CONTENTS/MacOS" \
    "$APP_CONTENTS/libexec/anynt" \
    "$APP_CONTENTS/Resources/guest/System32" \
    "$APP_CONTENTS/Resources/guest/SysWOW64"

  # Native Mach-O binaries in Contents/MacOS; HostBinaries::discover() resolves
  # Contents/libexec/anynt and Contents/Resources/guest automatically.
  # Copy pre-rewrite originals from BUILD_DIR / MANAGER_DIR so bundle_and_sign_tree
  # cleanly rewrites to @executable_path/..[/..]/Frameworks for the .app layout.
  install -m 0755 "${MANAGER_DIR}/target/release/anynt-manager" "$APP_CONTENTS/MacOS/anynt-manager"
  install -m 0755 "${MANAGER_DIR}/target/release/anyntctl"      "$APP_CONTENTS/MacOS/anyntctl"

  for f in "${REQUIRED_HOST_BINS[@]}" "${OPTIONAL_GPU_BINS[@]}"; do
    [ -f "${BUILD_DIR}/${f}" ] && install -m 0755 "${BUILD_DIR}/${f}" "$APP_CONTENTS/libexec/anynt/${f}"
  done
  for f in "$STAGE_ROOT"/share/anynt/guest/System32/*; do
    [ -f "$f" ] && install -m 0644 "$f" "$APP_CONTENTS/Resources/guest/System32/$(basename "$f")"
  done
  for f in "$STAGE_ROOT"/share/anynt/guest/SysWOW64/*; do
    [ -f "$f" ] && install -m 0644 "$f" "$APP_CONTENTS/Resources/guest/SysWOW64/$(basename "$f")"
  done
  install -m 0644 "$STAGE_ROOT/share/anynt/LICENSE"   "$APP_CONTENTS/Resources/LICENSE"
  install -m 0644 "$STAGE_ROOT/share/anynt/anynt.svg" "$APP_CONTENTS/Resources/anynt.svg"

  ICON_PLIST_ENTRY=""
  if build_icns "manager/crates/anynt-manager/ui/icons/logo.svg" "$APP_CONTENTS/Resources/AnyNT.icns"; then
    ICON_PLIST_ENTRY="  <key>CFBundleIconFile</key>
  <string>AnyNT</string>"
  fi

  cat > "$APP_CONTENTS/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>AnyNT Manager</string>
  <key>CFBundleExecutable</key>
  <string>anynt-manager</string>
  <key>CFBundleIdentifier</key>
  <string>org.anynt.manager</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>AnyNT Manager</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
${ICON_PLIST_ENTRY}
  <key>LSArchitecturePriority</key>
  <array>
    <string>arm64</string>
  </array>
  <key>LSMinimumSystemVersion</key>
  <string>14.4</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSMicrophoneUsageDescription</key>
  <string>AnyNT forwards host microphone input to Windows applications via pntsound.</string>
  <key>NSSupportsAutomaticGraphicsSwitching</key>
  <true/>
</dict>
</plist>
EOF

  # Bundle all non-system dylibs + relocatable MoltenVK_icd.json into Contents/Frameworks & Resources,
  # rewrite rpaths/install names, verify zero Homebrew refs, and inside-out ad-hoc sign all inner Mach-Os.
  bundle_and_sign_tree \
    "AnyNT Manager.app" \
    "$APP_CONTENTS/Frameworks" \
    "$APP_CONTENTS/Resources/vulkan/icd.d/MoltenVK_icd.json" \
    "../../../Frameworks/libMoltenVK.dylib" \
    "$APP_CONTENTS/MacOS" \
    "@executable_path/../Frameworks" \
    "$APP_CONTENTS/libexec/anynt" \
    "@executable_path/../../Frameworks"

  # Ad-hoc sign the outer .app bundle without hardened runtime so MAP_JIT stays enabled on Apple Silicon.
  if command -v codesign >/dev/null 2>&1; then
    codesign --force --sign "${CODESIGN_IDENTITY:--}" "$APP_DIR" >/dev/null 2>&1
    codesign --verify --deep --strict "$APP_DIR"
  fi
fi

echo "[pkg] Staged complete macOS bundle at ${STAGE_ROOT}:"
(cd "$STAGE_ROOT" && find . -type f | sort | sed 's|^\./|  |')

# 4. Portable .tar.zst (or .tar.gz) archive (portable across BSD tar on macOS and GNU tar)
if [ "$BUILD_TAR" -eq 1 ]; then
  if command -v zstd >/dev/null 2>&1; then
    TAR_OUT="${DIST_DIR}/${STAGE_NAME}.tar.zst"
    COPYFILE_DISABLE=1 tar -C "$DIST_DIR" -cf - "$STAGE_NAME" | zstd -19 -T0 -f -o "$TAR_OUT"
  else
    TAR_OUT="${DIST_DIR}/${STAGE_NAME}.tar.gz"
    COPYFILE_DISABLE=1 tar -C "$DIST_DIR" -czf "$TAR_OUT" "$STAGE_NAME"
  fi
  echo "[pkg] Portable archive: ${TAR_OUT} ($(du -h "$TAR_OUT" | cut -f1))"
fi

echo "[pkg] Done."
