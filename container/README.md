# AnyNT Container Runtime (Windows 11 x64 inside Linux Docker)

Run unmodified Windows 11 x64 CLI tools, GUI applications, and full desktops inside standard Linux Docker containers on x86_64 hosts — **no KVM, no QEMU, no VM boot time**.

## Requirements

- Linux host kernel >= 5.11 with `CONFIG_GENERIC_ENTRY` (`PR_SET_SYSCALL_USER_DISPATCH`) — standard on Debian 12+, Ubuntu 22.04+, Proxmox VE 8+, RHEL 9+.
- Prepared Windows 11 x64 rootfs directory (extracted via `pntsetup` from an official Windows 11 x64 ISO).
- Docker container flags:
  - `--cap-add=SYS_PTRACE` (for `process_vm_readv` cross-process/memory operations)
  - `--security-opt seccomp=unconfined` (or custom profile allowing `prctl(PR_SET_SYSCALL_USER_DISPATCH)` and `process_vm_*`)
  - `--shm-size=2g` (for Win32k surfaces and Chromium/Edge shared memory)
  - Optional `--device /dev/dri:/dev/dri` (hardware Direct3D 11 via host Vulkan / Mesa ANV / RADV)
  - Optional `--cap-add=SYS_ADMIN` with `-v /path/to/rootfs:/rootfs:ro` for automatic stateless OverlayFS isolation!

## Build the Image

From the repository root:

```bash
docker build -f container/Dockerfile.x86_64 -t anynt:x86_64 .
```

## Usage

### 1. Headless CLI Mode (CI / Build / Testing)

```bash
docker run --rm \
  --cap-add=SYS_PTRACE \
  --security-opt seccomp=unconfined \
  --shm-size=1g \
  -v /path/to/win11-rootfs:/rootfs \
  anynt:x86_64 cmd.exe /c "ver && echo Hello from AnyNT Container!"
```

### 2. Stateless Read-Only RootFS Mode (OverlayFS)

Multiple containers can share one read-only Windows 11 rootfs simultaneously with zero cross-contamination:

```bash
docker run --rm \
  --cap-add=SYS_PTRACE --cap-add=SYS_ADMIN \
  --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  --shm-size=1g \
  -v /path/to/win11-rootfs:/rootfs:ro \
  anynt:x86_64 cmd.exe /c "echo ephemeral > C:\test.txt && type C:\test.txt"
```

### 3. Full Windows 11 Desktop Mode (VNC + Hardware GPU)

```bash
docker run -d --name anynt-win11 \
  --cap-add=SYS_PTRACE \
  --security-opt seccomp=unconfined \
  --shm-size=2g \
  --device /dev/dri:/dev/dri \
  -p 5901:5901 \
  -e ANYNT_RESOLUTION=1280x800 \
  -v /path/to/win11-rootfs:/rootfs \
  anynt:x86_64 desktop
```

Connect with any VNC viewer to `<host>:5901`.
