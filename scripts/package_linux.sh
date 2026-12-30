#!/usr/bin/env bash
# Assemble complete Linux distribution packages (.tar.zst and .deb) for AnyNT
# containing ALL components:
#
#   /usr/ (or portable root)
#   ├── bin/
#   │   ├── anynt-manager
#   │   └── anyntctl
#   ├── libexec/anynt/
#   │   ├── anynt
#   │   ├── pntsetup
#   │   ├── pntview
#   │   ├── pntgpu
#   │   └── pntsound
#   └── share/
#       ├── anynt/guest/
#       │   ├── System32/{pntshell.exe, pntd3d.dll, pntaudio.dll, pntvk.dll, pntsxs.dll, pntwincredui.dll}
#       │   └── SysWOW64/{pntd3d.dll, pntaudio.dll, pntvk.dll, pntsxs.dll, pntwincredui.dll}
#       ├── applications/anynt-manager.desktop
#       └── icons/hicolor/scalable/apps/anynt.svg
#
# Usage:
#   scripts/package_linux.sh [--version 0.1.0] [--skip-build] [--no-deb] [--no-tar]
#
# Environment overrides:
#   BUILD_DIR       CMake build dir (default: build)
#   MANAGER_DIR     Rust workspace dir (default: manager)
#   DIST_DIR        Output directory (default: dist)
#   BOX64_ROOT      Passed to CMake on LoongArch64 if set
#   BOX64_CPU_LIB   Passed to CMake on LoongArch64 if set
#   GUEST_FALLBACK_ROOTFS  Optional existing rootfs to source guest PE files if --skip-build is used
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION=""
SKIP_BUILD=0
BUILD_DEB=1
BUILD_TAR=1

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --no-deb) BUILD_DEB=0; shift ;;
    --no-tar) BUILD_TAR=0; shift ;;
    -h|--help)
      sed -n '2,32p' "$0"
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
MANAGER_DIR="${MANAGER_DIR:-manager}"
DIST_DIR="${DIST_DIR:-dist}"

HOST_ARCH="$(uname -m)"
case "$HOST_ARCH" in
  x86_64|amd64)   DEB_ARCH="amd64";   TAR_ARCH="x86_64" ;;
  loongarch64|loong64) DEB_ARCH="loong64"; TAR_ARCH="loongarch64" ;;
  aarch64|arm64)  DEB_ARCH="arm64";   TAR_ARCH="aarch64" ;;
  *)              DEB_ARCH="$HOST_ARCH"; TAR_ARCH="$HOST_ARCH" ;;
esac

echo "[pkg] AnyNT v${VERSION} (${TAR_ARCH} / deb:${DEB_ARCH})"

# 1. Build all three layers unless --skip-build is requested.
if [ "$SKIP_BUILD" -eq 0 ]; then
  echo "[pkg] 1/3 Building C++ host runtime (anynt, pntsetup, pntview, pntgpu, pntsound)..."
  cmake_args=(-S kernel -B "$BUILD_DIR" -G Ninja -DCMAKE_BUILD_TYPE=Release)
  [ -n "${BOX64_ROOT:-}" ] && cmake_args+=("-DBOX64_ROOT=${BOX64_ROOT}")
  [ -n "${BOX64_CPU_LIB:-}" ] && cmake_args+=("-DBOX64_CPU_LIB=${BOX64_CPU_LIB}")
  cmake "${cmake_args[@]}"
  cmake --build "$BUILD_DIR" -j"$(nproc)"

  echo "[pkg] 2/3 Building Rust manager & CLI (anynt-manager, anyntctl)..."
  (cd "$MANAGER_DIR" && cargo build --release --workspace)

  echo "[pkg] 3/3 Building Windows Guest PE components (System32 + SysWOW64)..."
  if [ "$TAR_ARCH" = "aarch64" ]; then
    ./scripts/build_driver.sh
    ./scripts/build_shell.sh
  else
    ./scripts/build_driver_mingw.sh all
  fi
fi

# 2. Stage the complete FHS tree cleanly into a fresh directory.
STAGE_NAME="anynt-${VERSION}-linux-${TAR_ARCH}"
STAGE_ROOT="${DIST_DIR}/${STAGE_NAME}"
rm -rf "$STAGE_ROOT"
mkdir -p \
  "$STAGE_ROOT/bin" \
  "$STAGE_ROOT/libexec/anynt" \
  "$STAGE_ROOT/share/anynt/guest/System32" \
  "$STAGE_ROOT/share/anynt/guest/SysWOW64" \
  "$STAGE_ROOT/share/applications" \
  "$STAGE_ROOT/share/icons/hicolor/scalable/apps"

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

# Host C++ runtime binaries
HOST_BINS=(anynt pntsetup pntview pntgpu pntsound)
for bin in "${HOST_BINS[@]}"; do
  require_copy "${BUILD_DIR}/${bin}" "$STAGE_ROOT/libexec/anynt/${bin}" 0755
done

# Helper to find a guest PE file in build/guest{64,32}, build/guest, or optional fallback rootfs
copy_guest_pe() {
  local sub="$1"
  local src_name="$2"
  local dst_name="${3:-$2}"
  local primary=""
  if [ "$sub" = "System32" ]; then
    for cand in "${BUILD_DIR}/guest64/${src_name}" "${BUILD_DIR}/guest/${src_name}" \
                "${GUEST_FALLBACK_ROOTFS:-}/Windows/System32/${dst_name}"; do
      if [ -f "$cand" ]; then primary="$cand"; break; fi
    done
  else
    for cand in "${BUILD_DIR}/guest32/${src_name}" "${BUILD_DIR}/guest/${src_name}" \
                "${GUEST_FALLBACK_ROOTFS:-}/Windows/SysWOW64/${dst_name}"; do
      if [ -f "$cand" ]; then primary="$cand"; break; fi
    done
  fi
  if [ -z "$primary" ]; then
    echo "[pkg] ERROR: missing Windows Guest PE: ${sub}/${dst_name} (src: ${src_name})" >&2
    if [ "$TAR_ARCH" = "aarch64" ]; then
      echo "      Run: ./scripts/build_driver.sh && ./scripts/build_shell.sh" >&2
    else
      echo "      Run: ./scripts/build_driver_mingw.sh all" >&2
    fi
    exit 1
  fi
  install -m 0644 "$primary" "$STAGE_ROOT/share/anynt/guest/${sub}/${dst_name}"
}

if [ "$TAR_ARCH" = "aarch64" ]; then
  # Windows 11 ARM64: native ARM64 shell & drivers + x64 (*64.dll) in System32, x86 (*32.dll) in SysWOW64
  GUEST_ARM64_SYS32=(
    pntshell.exe pntd3d.dll pntaudio.dll pntvk.dll pntsxs.dll pntwincredui.dll
    pntd3d64.dll pntaudio64.dll pntvk64.dll pntsxs64.dll pntwincredui64.dll
  )
  for f in "${GUEST_ARM64_SYS32[@]}"; do copy_guest_pe System32 "$f" "$f"; done
  for base in pntd3d pntaudio pntvk pntsxs pntwincredui; do
    copy_guest_pe SysWOW64 "${base}32.dll" "${base}.dll"
  done
else
  GUEST_SYS32=(pntshell.exe pntd3d.dll pntaudio.dll pntvk.dll pntsxs.dll pntwincredui.dll)
  GUEST_WOW64=(pntd3d.dll pntaudio.dll pntvk.dll pntsxs.dll pntwincredui.dll)
  for f in "${GUEST_SYS32[@]}"; do copy_guest_pe System32 "$f" "$f"; done
  for f in "${GUEST_WOW64[@]}"; do copy_guest_pe SysWOW64 "$f" "$f"; done
fi

# Desktop entry & vector icon
require_copy "packaging/anynt-manager.desktop" "$STAGE_ROOT/share/applications/anynt-manager.desktop" 0644
require_copy "manager/crates/anynt-manager/ui/icons/logo.svg" "$STAGE_ROOT/share/icons/hicolor/scalable/apps/anynt.svg" 0644
require_copy "LICENSE" "$STAGE_ROOT/share/anynt/LICENSE" 0644

echo "[pkg] Staged complete tree at ${STAGE_ROOT}:"
(cd "$STAGE_ROOT" && find . -type f | sort | sed 's|^\./|  |')

# 3. Portable .tar.zst archive
if [ "$BUILD_TAR" -eq 1 ]; then
  if command -v zstd >/dev/null 2>&1; then
    TAR_OUT="${DIST_DIR}/${STAGE_NAME}.tar.zst"
    tar -C "$DIST_DIR" -I "zstd -19 -T0" -cf "$TAR_OUT" "$STAGE_NAME"
  else
    TAR_OUT="${DIST_DIR}/${STAGE_NAME}.tar.gz"
    tar -C "$DIST_DIR" -czf "$TAR_OUT" "$STAGE_NAME"
  fi
  echo "[pkg] Portable archive: ${TAR_OUT} ($(du -h "$TAR_OUT" | cut -f1))"
fi

# 4. Native Debian .deb package
if [ "$BUILD_DEB" -eq 1 ]; then
  if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "[pkg] WARNING: dpkg-deb not found, skipping .deb package" >&2
  else
    DEB_ROOT="${DIST_DIR}/deb-${VERSION}-${DEB_ARCH}"
    rm -rf "$DEB_ROOT"
    mkdir -p "$DEB_ROOT/DEBIAN" "$DEB_ROOT/usr"
    cp -a "$STAGE_ROOT/." "$DEB_ROOT/usr/"
    # Point desktop entry explicitly to /usr/bin/anynt-manager in installed .deb
    sed -i 's|^Exec=anynt-manager|Exec=/usr/bin/anynt-manager|' \
      "$DEB_ROOT/usr/share/applications/anynt-manager.desktop"

    INSTALLED_KB="$(du -sk "$DEB_ROOT/usr" | cut -f1)"
    cat > "$DEB_ROOT/DEBIAN/control" <<EOF
Package: anynt
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_KB}
Maintainer: AnyNT Maintainers <jiangcuo@bingsin.com>
Homepage: https://github.com/jiangcuo/AnyNT
Depends: libc6, libstdc++6, libsdl2-2.0-0, libvulkan1, libgtk-3-0, libfontconfig1, libxkbcommon0, libx11-6
Recommends: libpipewire-0.3-0 | libasound2, mesa-vulkan-drivers
Description: Run unmodified Windows 11 apps natively on Linux (x86_64, ARM64, LoongArch64)
 AnyNT provides a user-mode Windows NT compatibility runtime (x86_64 SUD,
 ARM64 seccomp, and LoongArch64 Box64+LBT), Windows Guest driver DLLs & desktop
 shell, the anyntctl CLI, and the native Rust + Slint desktop manager.
EOF

    cat > "$DEB_ROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
exit 0
EOF
    chmod 0755 "$DEB_ROOT/DEBIAN/postinst"

    DEB_OUT="${DIST_DIR}/anynt_${VERSION}_${DEB_ARCH}.deb"
    dpkg-deb --root-owner-group --build "$DEB_ROOT" "$DEB_OUT" >/dev/null
    rm -rf "$DEB_ROOT"
    echo "[pkg] Debian package:   ${DEB_OUT} ($(du -h "$DEB_OUT" | cut -f1))"
  fi
fi

echo "[pkg] Done."
