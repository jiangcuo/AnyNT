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
    exec /usr/local/bin/anynt --root "$ROOT" "$@"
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
