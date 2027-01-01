#!/usr/bin/env bash
set -euo pipefail

ROOT="${ANYNT_ROOT:-/rootfs}"
SESSION="${ANYNT_SESSION:-anynt}"
RES="${ANYNT_RESOLUTION:-1280x800}"
DPI="${ANYNT_DPI:-96}"
VNC_PORT="${ANYNT_VNC_PORT:-5901}"

# If /rootfs is mounted read-only and CAP_SYS_ADMIN is available (or ANYNT_OVERLAY=1),
# automatically layer a writable tmpfs-backed OverlayFS so stateless Windows containers work
# even when the container's own /tmp resides on Docker's overlay2 filesystem.
if [ "${ANYNT_OVERLAY:-0}" = "1" ] || { [ -d "$ROOT" ] && ! [ -w "$ROOT" ]; }; then
    OVL_BASE="/tmp/anynt-ovl"
    MERGED="/tmp/anynt-rootfs"
    mkdir -p "$OVL_BASE" "$MERGED"
    mount -t tmpfs tmpfs "$OVL_BASE" 2>/dev/null || true
    UPPER="$OVL_BASE/upper"
    WORK="$OVL_BASE/work"
    mkdir -p "$UPPER" "$WORK"
    if mount -t overlay overlay -o "lowerdir=$ROOT,upperdir=$UPPER,workdir=$WORK" "$MERGED" 2>/dev/null; then
        echo "[anynt-container] Mounted writable OverlayFS over $ROOT -> $MERGED" >&2
        ROOT="$MERGED"
    else
        echo "[anynt-container] Warning: $ROOT is read-only and overlay mount failed (add --cap-add=SYS_ADMIN --security-opt apparmor=unconfined); continuing directly" >&2
    fi
fi

if [ ! -f "$ROOT/Windows/System32/ntdll.dll" ]; then
    echo "[anynt-container] ERROR: Windows 11 x64 rootfs not found at $ROOT/Windows/System32/ntdll.dll" >&2
    echo "[anynt-container] Mount a prepared rootfs with: -v /host/path/to/rootfs:/rootfs" >&2
    exit 1
fi

export POCKETNT_ROOT="$ROOT"
export POCKETNT_SCREEN_SIZE="$RES"
export POCKETNT_DPI="$DPI"

# Allow users to pass anynt flags directly or run a Windows command in CLI mode.
if [ $# -gt 0 ] && [ "$1" != "desktop" ]; then
    if [ "$1" = "bash" ] || [ "$1" = "sh" ] || [ "$1" = "/bin/bash" ] || [ "$1" = "/bin/sh" ]; then
        exec "$@"
    fi
    if [ "$1" = "probe-gpu" ]; then
        exec /usr/local/bin/pntgpu --probe
    fi
    if [ "$1" = "msys" ] || [ "$1" = "winbash" ]; then
        shift
        if [ ! -f "$ROOT/msys64/usr/bin/bash.exe" ]; then
            echo "[anynt-container] ERROR: MSYS2 bash not found at $ROOT/msys64/usr/bin/bash.exe" >&2
            exit 127
        fi
        if [ $# -eq 0 ]; then
            exec env POCKETNT_GPU="${POCKETNT_GPU:-0}" /usr/local/bin/anynt --root "$ROOT" --no-console 'C:\msys64\usr\bin\bash.exe' -l
        elif [[ "$1" == -* ]]; then
            exec env POCKETNT_GPU="${POCKETNT_GPU:-0}" /usr/local/bin/anynt --root "$ROOT" --no-console 'C:\msys64\usr\bin\bash.exe' "$@"
        else
            exec env POCKETNT_GPU="${POCKETNT_GPU:-0}" /usr/local/bin/anynt --root "$ROOT" --no-console 'C:\msys64\usr\bin\bash.exe' -lc "$*"
        fi
    fi
    # Execute absolute Linux binaries directly, but never hijack Windows PEs/scripts under $ROOT.
    if [[ "$1" == /* ]] && [ -f "$1" ] && [ -x "$1" ]; then
        _lc1="${1,,}"
        if [[ "$1" != "$ROOT"/* ]] && [[ "$_lc1" != *.exe ]] && [[ "$_lc1" != *.bat ]] && [[ "$_lc1" != *.cmd ]]; then
            exec "$@"
        fi
    fi
    # Forward explicit anynt CLI flags directly.
    if [[ "$1" == -* ]]; then
        exec env POCKETNT_GPU="${POCKETNT_GPU:-0}" /usr/local/bin/anynt --root "$ROOT" "$@"
    fi

    # Resolve bare Windows commands across installed toolchains so .exe tools run directly
    # without cmd.exe, while .bat/.cmd wrappers (e.g. flutter.bat) auto-delegate to cmd.exe /c.
    resolve_win_cmd() {
        local cmd="$1"
        local lower="${cmd,,}"
        if [[ "$cmd" == *\\* ]] || [[ "$cmd" == */* ]] || [[ "$cmd" == *:* ]]; then
            printf '%s\n' "$cmd"
            return 0
        fi
        local arch
        arch="$(uname -m)"
        local -a dirs=()
        dirs+=("$ROOT/rust/cargo/bin")
        if [ "$arch" = "aarch64" ] || [ "$arch" = "arm64" ]; then
            dirs+=("$ROOT/msys64/clangarm64/bin" "$ROOT/msys64/mingw64/bin" "$ROOT/msys64/ucrt64/bin")
        else
            dirs+=("$ROOT/msys64/mingw64/bin" "$ROOT/msys64/ucrt64/bin" "$ROOT/msys64/clangarm64/bin")
        fi
        dirs+=("$ROOT/flutter/bin" "$ROOT/flutter/bin/cache/dart-sdk/bin")
        dirs+=("$ROOT/git/cmd" "$ROOT/git/bin")
        local d
        if [ "$arch" = "aarch64" ] || [ "$arch" = "arm64" ]; then
            for d in "$ROOT"/BuildTools/VC/Tools/MSVC/*/bin/Hostarm64/arm64 \
                     "$ROOT"/BuildTools/VC/Tools/MSVC/*/bin/Hostx64/x64 \
                     "$ROOT/BuildTools/MSBuild/Current/Bin/arm64" \
                     "$ROOT/BuildTools/MSBuild/Current/Bin/amd64" \
                     "$ROOT/BuildTools/MSBuild/Current/Bin"; do
                [ -d "$d" ] && dirs+=("$d")
            done
        else
            for d in "$ROOT"/BuildTools/VC/Tools/MSVC/*/bin/Hostx64/x64 \
                     "$ROOT/BuildTools/MSBuild/Current/Bin/amd64" \
                     "$ROOT/BuildTools/MSBuild/Current/Bin"; do
                [ -d "$d" ] && dirs+=("$d")
            done
        fi
        dirs+=(
            "$ROOT/BuildTools/Common7/IDE/CommonExtensions/Microsoft/CMake/CMake/bin"
            "$ROOT/BuildTools/Common7/IDE/CommonExtensions/Microsoft/CMake/Ninja"
        )
        if [ "$arch" = "aarch64" ] || [ "$arch" = "arm64" ]; then
            for d in "$ROOT/Program Files (x86)/Windows Kits/10/bin"/10.0.*/arm64 \
                     "$ROOT/Program Files (x86)/Windows Kits/10/bin"/10.0.*/x64; do
                [ -d "$d" ] && dirs+=("$d")
            done
        else
            for d in "$ROOT/Program Files (x86)/Windows Kits/10/bin"/10.0.*/x64; do
                [ -d "$d" ] && dirs+=("$d")
            done
        fi
        dirs+=(
            "$ROOT/Program Files (x86)/Microsoft Visual Studio/Installer"
            "$ROOT/msys64/usr/bin"
            "$ROOT/Windows/System32"
            "$ROOT/Windows/System32/WindowsPowerShell/v1.0"
            "$ROOT/Windows"
        )

        local -a cands=()
        if [[ "$lower" == *.exe ]] || [[ "$lower" == *.bat ]] || [[ "$lower" == *.cmd ]]; then
            cands=("$cmd")
        else
            cands=("${cmd}.exe" "${cmd}.bat" "${cmd}.cmd")
        fi

        local c hit rel entry
        for d in "${dirs[@]}"; do
            [ -d "$d" ] || continue
            for c in "${cands[@]}"; do
                if [ -f "$d/$c" ]; then
                    hit="$d/$c"
                    rel="${hit#"$ROOT"/}"
                    printf 'C:\\%s\n' "${rel//\//\\}"
                    return 0
                fi
            done
        done
        # Case-insensitive fallback (e.g. "msbuild" -> "MSBuild.exe") on case-sensitive Linux FS.
        for d in "${dirs[@]}"; do
            [ -d "$d" ] || continue
            for entry in "$d"/*; do
                [ -f "$entry" ] || continue
                local b="${entry##*/}"
                local bl="${b,,}"
                for c in "${cands[@]}"; do
                    if [ "$bl" = "${c,,}" ]; then
                        rel="${entry#"$ROOT"/}"
                        printf 'C:\\%s\n' "${rel//\//\\}"
                        return 0
                    fi
                done
            done
        done
        printf '%s\n' "$cmd"
        return 0
    }

    WIN_CMD="$(resolve_win_cmd "$1")"
    shift
    WIN_CMD_LC="${WIN_CMD,,}"
    if [[ "$WIN_CMD_LC" == *.bat ]] || [[ "$WIN_CMD_LC" == *.cmd ]]; then
        exec env POCKETNT_GPU="${POCKETNT_GPU:-0}" /usr/local/bin/anynt --root "$ROOT" --no-console 'C:\Windows\System32\cmd.exe' /c "$WIN_CMD" "$@"
    fi
    exec env POCKETNT_GPU="${POCKETNT_GPU:-0}" /usr/local/bin/anynt --root "$ROOT" --no-console "$WIN_CMD" "$@"
fi

# ---- Desktop VNC Mode ---------------------------------------------------------------
echo "[anynt-container] Starting AnyNT Desktop Mode (resolution=${RES}, dpi=${DPI}, vnc=:${VNC_PORT})" >&2

if [ -e /dev/dri/renderD128 ]; then
    echo "[anynt-container] Probing Vulkan GPU..." >&2
    /usr/local/bin/pntgpu --probe >&2 || echo "[anynt-container] Vulkan GPU probe failed; falling back to WARP" >&2
fi

LOG_DIR="/tmp/anynt-logs"
mkdir -p "$LOG_DIR"

Xvnc :1 \
    -geometry "$RES" \
    -depth 24 \
    -rfbport "$VNC_PORT" \
    -SecurityTypes None \
    -AlwaysShared \
    -AcceptSetDesktopSize=1 \
    >"$LOG_DIR/xvnc.log" 2>&1 &
XVNC_PID=$!

cleanup() {
    echo "[anynt-container] Shutting down..." >&2
    kill "${VIEW_PID:-}" "${SESSION_PID:-}" "${XVNC_PID:-}" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup TERM INT EXIT

sleep 1
if ! kill -0 "$XVNC_PID" 2>/dev/null; then
    echo "[anynt-container] Xvnc failed to start:" >&2
    cat "$LOG_DIR/xvnc.log" >&2
    exit 1
fi

/usr/local/bin/anynt --root "$ROOT" --session "$SESSION" \
    >"$LOG_DIR/session.log" 2>&1 &
SESSION_PID=$!
sleep 1

if ! kill -0 "$SESSION_PID" 2>/dev/null; then
    echo "[anynt-container] anynt --session failed to start:" >&2
    cat "$LOG_DIR/session.log" >&2
    exit 1
fi

export DISPLAY=:1
export SDL_VIDEODRIVER=x11
export SDL_RENDER_DRIVER=software

RES_W="${RES%x*}"
RES_H="${RES#*x}"

# Launch desktop shell (pntshell.exe hosts desktop wallpaper, Recycle Bin, taskbar, Start menu) via pntview.
/usr/local/bin/pntview \
    --session "$SESSION" \
    --width "$RES_W" \
    --height "$RES_H" \
    --title "AnyNT Windows 11 Desktop" \
    --run 'C:\Windows\System32\pntshell.exe' \
    >"$LOG_DIR/pntview.log" 2>&1 &
VIEW_PID=$!

# Optional extra autostart program sent cleanly into the SAME session via abstract socket.
if [ -n "${ANYNT_AUTOSTART:-}" ]; then
    (
        sleep 2
        python3 -c "
import socket, os
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(b'\0' + os.environ['ANYNT_SESSION'].encode())
s.sendall(b'r\t' + os.environ['ANYNT_AUTOSTART'].encode() + b'\n')
s.close()
" 2>/dev/null || true
    ) &
fi

echo "[anynt-container] Desktop ready! Connect via VNC to port ${VNC_PORT}." >&2
wait -n "$XVNC_PID" "$SESSION_PID" "$VIEW_PID"
