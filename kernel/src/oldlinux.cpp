#include "oldlinux.hpp"

#if defined(__ANDROID__)
#include <android/api-level.h>
#endif
#include <dirent.h>
#include <sys/mman.h>
#if defined(__linux__)
#include <sys/syscall.h>
#endif
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <vector>

#if defined(__linux__) && !defined(MAP_FIXED_NOREPLACE)
#define MAP_FIXED_NOREPLACE 0x100000
#endif

namespace pn {

bool pretend_old_linux() {
    static const bool old = std::getenv("POCKETNT_OLD_LINUX") != nullptr;
    return old;
}

void* map_at(u64 at, u64 size, int prot, int flags, int fd, u64 offset) {
#if defined(__linux__)
    if (!pretend_old_linux()) flags |= MAP_FIXED_NOREPLACE;
    void* p = mmap(reinterpret_cast<void*>(at), size, prot, flags, fd, static_cast<off_t>(offset));
    if (p == MAP_FAILED || reinterpret_cast<u64>(p) == at) return p;
    munmap(p, size);
    errno = EEXIST;
    return MAP_FAILED;
#else
    // macOS has no MAP_FIXED_NOREPLACE: hint `at` without MAP_FIXED and reject if XNU chose another VA.
    void* p = mmap(reinterpret_cast<void*>(at), size, prot, flags, fd, static_cast<off_t>(offset));
    if (p == MAP_FAILED || reinterpret_cast<u64>(p) == at) return p;
    munmap(p, size);
    errno = EEXIST;
    return MAP_FAILED;
#endif
}

void close_from(int lowest, int keep, int keep_end) {
    std::vector<int> all;
#if defined(__APPLE__)
    DIR* d = opendir("/dev/fd");
#else
    DIR* d = opendir("/proc/self/fd");
#endif
    if (d) {
        while (const dirent* e = readdir(d))
            if (e->d_name[0] != '.') all.push_back(std::atoi(e->d_name));
        closedir(d);
    } else {
        for (int fd = 0; fd < 1024; ++fd) all.push_back(fd);
    }
    for (int fd : all)
        if (fd >= lowest && (fd < keep || fd >= keep_end)) ::close(fd);
}

long copy_range(int from, long long* in, int to, long long* out, u64 size) {
#if defined(__linux__)
#if defined(__ANDROID__)
    static const bool known = !pretend_old_linux() && android_get_device_api_level() >= 34;
#else
    static const bool known = !pretend_old_linux();
#endif
    if (!known) {
        errno = ENOSYS;
        return -1;
    }
    return syscall(SYS_copy_file_range, from, in, to, out, size, 0u);
#else
    (void)from;
    (void)in;
    (void)to;
    (void)out;
    (void)size;
    errno = ENOSYS;
    return -1;
#endif
}

}  // namespace pn
