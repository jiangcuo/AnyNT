#!/usr/bin/env bash
# Assemble complete Linux distribution packages (.tar.zst, .deb, and .rpm) for AnyNT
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
#   │   ├── pntgpu        (when built with Vulkan)
#   │   ├── pntvk         (when built with Vulkan)
#   │   └── pntsound
#   └── share/
#       ├── anynt/
#       │   ├── LICENSE
#       │   └── guest/
#       │       ├── System32/{pntshell.exe, pntd3d.dll, pntaudio.dll, pntvk.dll, pntgl.dll, pntsxs.dll, pntui.dll, pntwincredui.dll, hevcdecoder.dll, pntvk.json[, *64.dll on aarch64]}
#       │       └── SysWOW64/{pntd3d.dll, pntaudio.dll, pntvk.dll, pntgl.dll, pntsxs.dll, pntui.dll, pntwincredui.dll, hevcdecoder.dll, pntvk.json}
#       ├── applications/anynt-manager.desktop
#       └── icons/hicolor/scalable/apps/anynt.svg
#
# Usage:
#   scripts/package_linux.sh [--version 1.0.0] [--release 1] [--arch x86_64|aarch64|loongarch64]
#                            [--skip-build] [--no-deb] [--no-rpm] [--no-tar] [--require-gpu]
#
# Environment overrides:
#   TARGET_ARCH            Target Linux arch: x86_64 | aarch64 | loongarch64 (default: uname -m)
#   PKG_RELEASE            Package revision number for .deb and .rpm (default: 1)
#   BUILD_DIR              CMake build dir (default: build)
#   GUEST_DIR              Optional prebuilt Windows guest PE root (supports System32/SysWOW64, guest64/guest32, or flat build/guest)
#   MANAGER_DIR            Rust workspace dir (default: manager)
#   CARGO_TARGET           Optional Rust target triple for cross-compilation (e.g. loongarch64-unknown-linux-gnu)
#   CMAKE_TOOLCHAIN_FILE   Optional CMake cross-compilation toolchain file
#   DIST_DIR               Output directory (default: dist)
#   ZIG                    Path to zig binary for Windows guest PEs (default: zig)
#   TOOL                   Guest PE compiler for build_driver_mingw.sh: auto | zig | mingw (default: auto)
#   BOX64_ROOT             Passed to CMake on LoongArch64 if set
#   BOX64_CPU_LIB          Passed to CMake on LoongArch64 if set
#   GUEST_FALLBACK_ROOTFS  Optional existing rootfs to source guest PE files if --skip-build is used
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION=""
PKG_RELEASE="${PKG_RELEASE:-1}"
TARGET_ARCH="${TARGET_ARCH:-}"
SKIP_BUILD=0
BUILD_DEB=1
BUILD_RPM=1
BUILD_TAR=1
REQUIRE_GPU=0

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --release) PKG_RELEASE="$2"; shift 2 ;;
    --arch) TARGET_ARCH="$2"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --no-deb) BUILD_DEB=0; shift ;;
    --no-rpm) BUILD_RPM=0; shift ;;
    --no-tar) BUILD_TAR=0; shift ;;
    --require-gpu) REQUIRE_GPU=1; shift ;;
    -h|--help)
      sed -n '2,43p' "$0"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$VERSION" ]; then
  VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' manager/Cargo.toml | head -n 1)"
  VERSION="${VERSION:-1.0.0}"
fi
VERSION="${VERSION#v}"

# Derive Debian- and RPM-compliant version/revision pairs so prereleases (~rc1, ~beta1, ~dev.*)
# always sort strictly lower than the final release (e.g. 0.6.0~rc1-1 < 0.6.0-1).
if [[ "$VERSION" =~ ^([0-9][0-9.]*)-([0-9]+)$ ]]; then
  UPSTREAM_VER="${BASH_REMATCH[1]}"
  PKG_RELEASE="${BASH_REMATCH[2]}"
  DEB_VERSION="${UPSTREAM_VER}-${PKG_RELEASE}"
  RPM_VERSION="${UPSTREAM_VER}"
elif [[ "$VERSION" =~ ^([0-9][0-9.]*)-([A-Za-z][A-Za-z0-9.+~-]*)$ ]]; then
  UPSTREAM_VER="${BASH_REMATCH[1]}"
  PRERELEASE="${BASH_REMATCH[2]//-/.}"
  DEB_VERSION="${UPSTREAM_VER}~${PRERELEASE}-${PKG_RELEASE}"
  RPM_VERSION="${UPSTREAM_VER}~${PRERELEASE}"
else
  DEB_VERSION="${VERSION}-${PKG_RELEASE}"
  RPM_VERSION="${VERSION//-/\~}"
fi

BUILD_DIR="${BUILD_DIR:-build}"
GUEST_DIR="${GUEST_DIR:-}"
MANAGER_DIR="${MANAGER_DIR:-manager}"
CARGO_TARGET="${CARGO_TARGET:-}"
DIST_DIR="${DIST_DIR:-dist}"
ZIG="${ZIG:-zig}"

RAW_ARCH="${TARGET_ARCH:-$(uname -m)}"
case "$RAW_ARCH" in
  x86_64|amd64)        DEB_ARCH="amd64";   RPM_ARCH="x86_64";      TAR_ARCH="x86_64" ;;
  loongarch64|loong64) DEB_ARCH="loong64"; RPM_ARCH="loongarch64"; TAR_ARCH="loongarch64" ;;
  aarch64|arm64)       DEB_ARCH="arm64";   RPM_ARCH="aarch64";     TAR_ARCH="aarch64" ;;
  *)                   DEB_ARCH="$RAW_ARCH"; RPM_ARCH="$RAW_ARCH"; TAR_ARCH="$RAW_ARCH" ;;
esac

echo "[pkg] AnyNT v${VERSION} (${TAR_ARCH} / deb:${DEB_VERSION}_${DEB_ARCH} / rpm:${RPM_VERSION}-${PKG_RELEASE}.${RPM_ARCH})"

# 1. Build all three layers unless --skip-build is requested.
if [ "$SKIP_BUILD" -eq 0 ]; then
  echo "[pkg] 1/3 Building C++ host runtime (anynt, pntsetup, pntview, pntgpu, pntvk, pntsound)..."
  cmake_args=(-S kernel -B "$BUILD_DIR" -G Ninja -DCMAKE_BUILD_TYPE=Release)
  [ -n "${CMAKE_TOOLCHAIN_FILE:-}" ] && cmake_args+=("-DCMAKE_TOOLCHAIN_FILE=${CMAKE_TOOLCHAIN_FILE}")
  [ -n "${BOX64_ROOT:-}" ] && cmake_args+=("-DBOX64_ROOT=${BOX64_ROOT}")
  [ -n "${BOX64_CPU_LIB:-}" ] && cmake_args+=("-DBOX64_CPU_LIB=${BOX64_CPU_LIB}")
  cmake "${cmake_args[@]}"
  cmake --build "$BUILD_DIR" -j"$(nproc)"

  echo "[pkg] 2/3 Building Rust manager & CLI (anynt-manager, anyntctl)..."
  cargo_args=(build --release --workspace)
  [ -n "$CARGO_TARGET" ] && cargo_args+=(--target "$CARGO_TARGET")
  (cd "$MANAGER_DIR" && cargo "${cargo_args[@]}")

  if [ -n "$GUEST_DIR" ] && [ -d "$GUEST_DIR" ]; then
    echo "[pkg] 3/3 Using prebuilt Windows Guest PE components from ${GUEST_DIR}..."
  else
    echo "[pkg] 3/3 Building Windows Guest PE components (System32 + SysWOW64)..."
    if [ "$TAR_ARCH" = "aarch64" ]; then
      ZIG="$ZIG" BUILD_DIR="$BUILD_DIR" ./scripts/build_driver.sh
      ZIG="$ZIG" BUILD_DIR="$BUILD_DIR" ./scripts/build_shell.sh
    else
      # Both x86_64 (SUD) and LoongArch64 (embedded Box64) run Windows 11 x64 + 32-bit WOW64.
      ZIG="$ZIG" BUILD_DIR="$BUILD_DIR" ./scripts/build_driver_mingw.sh all
    fi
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
if [ -n "$CARGO_TARGET" ]; then
  RUST_BIN_DIR="${MANAGER_DIR}/target/${CARGO_TARGET}/release"
else
  RUST_BIN_DIR="${MANAGER_DIR}/target/release"
fi
require_copy "${RUST_BIN_DIR}/anynt-manager" "$STAGE_ROOT/bin/anynt-manager" 0755
require_copy "${RUST_BIN_DIR}/anyntctl"      "$STAGE_ROOT/bin/anyntctl"      0755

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
    echo "      Install libvulkan-dev (or target libvulkan-dev:${DEB_ARCH}) and rebuild" >&2
    exit 1
  else
    echo "[pkg] NOTE: ${BUILD_DIR}/${bin} not built (install libvulkan-dev for GPU/Vulkan acceleration; WARP fallback active)" >&2
  fi
done

# Helper to find a guest PE file across GUEST_DIR, BUILD_DIR/guest{64,32}, BUILD_DIR/guest, or fallback rootfs
copy_guest_pe() {
  local sub="$1"
  local src_name="$2"
  local dst_name="${3:-$2}"
  local primary=""
  local cands=()

  if [ "$TAR_ARCH" = "aarch64" ]; then
    if [ "$sub" = "System32" ]; then
      [ -n "$GUEST_DIR" ] && cands+=("${GUEST_DIR}/System32/${dst_name}" "${GUEST_DIR}/${src_name}")
      cands+=("${BUILD_DIR}/guest/${src_name}" "build/guest/${src_name}")
      [ -n "${GUEST_FALLBACK_ROOTFS:-}" ] && cands+=("${GUEST_FALLBACK_ROOTFS}/Windows/System32/${dst_name}")
    else
      [ -n "$GUEST_DIR" ] && cands+=("${GUEST_DIR}/SysWOW64/${dst_name}" "${GUEST_DIR}/${src_name}")
      cands+=("${BUILD_DIR}/guest/${src_name}" "build/guest/${src_name}")
      [ -n "${GUEST_FALLBACK_ROOTFS:-}" ] && cands+=("${GUEST_FALLBACK_ROOTFS}/Windows/SysWOW64/${dst_name}")
    fi
  else
    if [ "$sub" = "System32" ]; then
      if [ -n "$GUEST_DIR" ]; then
        cands+=("${GUEST_DIR}/System32/${dst_name}" "${GUEST_DIR}/guest64/${src_name}" "${GUEST_DIR}/x64/${src_name}")
        [ "$dst_name" = "pntshell.exe" ] && cands+=("${GUEST_DIR}/pntshell64.exe")
        cands+=("${GUEST_DIR}/${src_name}")
      fi
      cands+=("${BUILD_DIR}/guest64/${src_name}" "${BUILD_DIR}/guest/x64/${src_name}")
      [ "$dst_name" = "pntshell.exe" ] && cands+=("${BUILD_DIR}/guest/pntshell64.exe")
      cands+=("build/guest64/${src_name}" "build/guest/x64/${src_name}")
      [ "$dst_name" = "pntshell.exe" ] && cands+=("build/guest/pntshell64.exe")
      [ -n "${GUEST_FALLBACK_ROOTFS:-}" ] && cands+=("${GUEST_FALLBACK_ROOTFS}/Windows/System32/${dst_name}")
    else
      local wow_flat="${dst_name%.dll}32.dll"
      if [ -n "$GUEST_DIR" ]; then
        cands+=("${GUEST_DIR}/SysWOW64/${dst_name}" "${GUEST_DIR}/guest32/${src_name}" "${GUEST_DIR}/${wow_flat}" "${GUEST_DIR}/${src_name}")
      fi
      cands+=("${BUILD_DIR}/guest32/${src_name}" "${BUILD_DIR}/guest/${wow_flat}" "build/guest32/${src_name}" "build/guest/${wow_flat}")
      [ -n "${GUEST_FALLBACK_ROOTFS:-}" ] && cands+=("${GUEST_FALLBACK_ROOTFS}/Windows/SysWOW64/${dst_name}")
    fi
  fi

  local cand
  for cand in "${cands[@]}"; do
    if [ -f "$cand" ]; then
      primary="$cand"
      break
    fi
  done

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

GUEST_DRIVERS=(pntd3d pntaudio pntvk pntgl pntsxs pntui pntwincredui hevcdecoder)

if [ "$TAR_ARCH" = "aarch64" ]; then
  # Windows 11 ARM64: native ARM64 shell & 8 drivers + x64 (*64.dll) in System32, x86 (*32.dll -> *.dll) in SysWOW64
  copy_guest_pe System32 "pntshell.exe" "pntshell.exe"
  for base in "${GUEST_DRIVERS[@]}"; do
    copy_guest_pe System32 "${base}.dll"   "${base}.dll"
    copy_guest_pe System32 "${base}64.dll" "${base}64.dll"
  done
  for base in "${GUEST_DRIVERS[@]}"; do
    copy_guest_pe SysWOW64 "${base}32.dll" "${base}.dll"
  done
else
  # Windows 11 x64 + 32-bit WOW64 (used identically on Linux x86_64 SUD and LoongArch64 Box64)
  copy_guest_pe System32 "pntshell.exe" "pntshell.exe"
  for base in "${GUEST_DRIVERS[@]}"; do
    copy_guest_pe System32 "${base}.dll" "${base}.dll"
    copy_guest_pe SysWOW64 "${base}.dll" "${base}.dll"
  done
fi

# Vulkan ICD manifest for Windows vulkan-1.dll (System32 & SysWOW64)
VK_JSON_FOUND=0
for vk_json in \
  "${GUEST_DIR:+${GUEST_DIR}/System32/pntvk.json}" \
  "${GUEST_DIR:+${GUEST_DIR}/guest64/pntvk.json}" \
  "${GUEST_DIR:+${GUEST_DIR}/pntvk.json}" \
  "${BUILD_DIR}/guest64/pntvk.json" \
  "${BUILD_DIR}/guest/pntvk.json" \
  "driver/vulkan/pntvk.json"; do
  if [ -n "$vk_json" ] && [ -f "$vk_json" ]; then
    install -m 0644 "$vk_json" "$STAGE_ROOT/share/anynt/guest/System32/pntvk.json"
    install -m 0644 "$vk_json" "$STAGE_ROOT/share/anynt/guest/SysWOW64/pntvk.json"
    VK_JSON_FOUND=1
    break
  fi
done
if [ "$VK_JSON_FOUND" -eq 0 ]; then
  echo "[pkg] ERROR: missing Windows Vulkan ICD manifest: driver/vulkan/pntvk.json" >&2
  exit 1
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
    DEB_ROOT="${DIST_DIR}/deb-${DEB_VERSION}-${DEB_ARCH}"
    rm -rf "$DEB_ROOT"
    mkdir -p "$DEB_ROOT/DEBIAN" "$DEB_ROOT/usr"
    cp -a "$STAGE_ROOT/." "$DEB_ROOT/usr/"
    # Point desktop entry explicitly to /usr/bin/anynt-manager in installed .deb
    sed -i 's|^Exec=anynt-manager|Exec=/usr/bin/anynt-manager|' \
      "$DEB_ROOT/usr/share/applications/anynt-manager.desktop"

    INSTALLED_KB="$(du -sk "$DEB_ROOT/usr" | cut -f1)"
    cat > "$DEB_ROOT/DEBIAN/control" <<EOF
Package: anynt
Version: ${DEB_VERSION}
Section: utils
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_KB}
Maintainer: AnyNT Maintainers <jiangcuo@bingsin.com>
Homepage: https://github.com/jiangcuo/AnyNT
Depends: libc6, libstdc++6, libsdl2-2.0-0, libvulkan1, libgtk-3-0t64 | libgtk-3-0, libfontconfig1, libxkbcommon0, libx11-6
Recommends: libpipewire-0.3-0t64 | libpipewire-0.3-0 | libasound2t64 | libasound2, mesa-vulkan-drivers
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

    DEB_OUT="${DIST_DIR}/anynt_${DEB_VERSION}_${DEB_ARCH}.deb"
    dpkg-deb --root-owner-group --build "$DEB_ROOT" "$DEB_OUT" >/dev/null
    rm -rf "$DEB_ROOT"
    echo "[pkg] Debian package:   ${DEB_OUT} ($(du -h "$DEB_OUT" | cut -f1))"
  fi
fi

# 5. Native RPM .rpm package (openEuler, Fedora, RHEL, openSUSE, etc.)
if [ "$BUILD_RPM" -eq 1 ]; then
  if ! command -v rpmbuild >/dev/null 2>&1; then
    echo "[pkg] WARNING: rpmbuild not found, skipping .rpm package" >&2
  else
    RPM_TOPDIR="$(mkdir -p "${DIST_DIR}/rpmbuild-${RPM_VERSION}-${PKG_RELEASE}-${RPM_ARCH}" && cd "${DIST_DIR}/rpmbuild-${RPM_VERSION}-${PKG_RELEASE}-${RPM_ARCH}" && pwd)"
    STAGE_ABS="$(cd "$STAGE_ROOT" && pwd)"
    rm -rf "$RPM_TOPDIR"
    mkdir -p "$RPM_TOPDIR"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}

    RPM_VULKAN_REQ=""
    if [ -f "$STAGE_ROOT/libexec/anynt/pntgpu" ] || [ -f "$STAGE_ROOT/libexec/anynt/pntvk" ]; then
      RPM_VULKAN_REQ="Requires:       libvulkan.so.1()(64bit)"
    fi

    cat > "$RPM_TOPDIR/SPECS/anynt.spec" <<EOF
%global debug_package %{nil}
%global _build_id_links none
%global __os_install_post %{nil}
%global __strip /bin/true
%global __objdump /bin/true
%global __brp_strip %{nil}
%global __brp_strip_comment_note %{nil}
%global __brp_strip_static_archive %{nil}
%global __brp_check_rpaths %{nil}
%define _binary_payload w2.xzdio

Name:           anynt
Version:        ${RPM_VERSION}
Release:        ${PKG_RELEASE}
Summary:        Run unmodified Windows 11 apps natively on Linux (x86_64, ARM64, LoongArch64)
License:        GPL-3.0-only
URL:            https://github.com/jiangcuo/AnyNT
AutoReqProv:    no
Requires:       libc.so.6()(64bit)
Requires:       libstdc++.so.6()(64bit)
Requires:       libSDL2-2.0.so.0()(64bit)
${RPM_VULKAN_REQ}
Requires:       libgtk-3.so.0()(64bit)
Requires:       libfontconfig.so.1()(64bit)
Requires:       libxkbcommon.so.0()(64bit)
Requires:       libX11.so.6()(64bit)
Recommends:     libpipewire-0.3.so.0()(64bit)
Recommends:     libasound.so.2()(64bit)

%description
AnyNT provides a user-mode Windows NT compatibility runtime (x86_64 SUD,
ARM64 seccomp, and LoongArch64 Box64+LBT), Windows Guest driver DLLs & desktop
shell, the anyntctl CLI, and the native Rust + Slint desktop manager.

%install
mkdir -p %{buildroot}/usr
cp -a "${STAGE_ABS}/." %{buildroot}/usr/
sed -i 's|^Exec=anynt-manager|Exec=/usr/bin/anynt-manager|' \
  %{buildroot}/usr/share/applications/anynt-manager.desktop

%post
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
exit 0

%files
%defattr(-,root,root,-)
/usr/bin/anynt-manager
/usr/bin/anyntctl
%dir /usr/libexec/anynt
/usr/libexec/anynt/*
%dir /usr/share/anynt
/usr/share/anynt/*
/usr/share/applications/anynt-manager.desktop
/usr/share/icons/hicolor/scalable/apps/anynt.svg
EOF

    rpmbuild_args=(
      --define "_topdir ${RPM_TOPDIR}"
      --define "_rpmdir ${RPM_TOPDIR}/RPMS"
      --target "${RPM_ARCH}-linux"
    )
    if [ "$RPM_ARCH" = "loongarch64" ] && ! rpm --showrc 2>/dev/null | grep -q 'loongarch64'; then
      cat > "$RPM_TOPDIR/rpmrc" <<'EOF'
arch_canon: loongarch64: loongarch64 23
buildarchtranslate: loongarch64: loongarch64
arch_compat: loongarch64: noarch
buildarch_compat: loongarch64: noarch
optflags: loongarch64: -O2 -g
EOF
      rpmbuild_args=(--rcfile "/usr/lib/rpm/rpmrc:${RPM_TOPDIR}/rpmrc" "${rpmbuild_args[@]}")
    fi

    rpmbuild "${rpmbuild_args[@]}" -bb "$RPM_TOPDIR/SPECS/anynt.spec" >/dev/null
    RPM_BUILT="$(find "$RPM_TOPDIR/RPMS" -name "anynt-${RPM_VERSION}-${PKG_RELEASE}.${RPM_ARCH}.rpm" -type f | head -n 1)"
    if [ -z "$RPM_BUILT" ] || [ ! -f "$RPM_BUILT" ]; then
      echo "[pkg] ERROR: rpmbuild succeeded but expected RPM was not found under $RPM_TOPDIR/RPMS" >&2
      find "$RPM_TOPDIR/RPMS" -type f >&2 || true
      exit 1
    fi
    RPM_OUT="${DIST_DIR}/anynt-${RPM_VERSION}-${PKG_RELEASE}.${RPM_ARCH}.rpm"
    cp -f "$RPM_BUILT" "$RPM_OUT"
    rm -rf "$RPM_TOPDIR"
    echo "[pkg] RPM package:      ${RPM_OUT} ($(du -h "$RPM_OUT" | cut -f1))"
  fi
fi

echo "[pkg] Done."
