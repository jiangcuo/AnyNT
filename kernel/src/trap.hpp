#pragma once

#include <string>

#include "nt.hpp"

namespace pn {

struct ImageInfo;

// Hotpatches exported Nt*/Zw* syscall stubs in ntdll.dll / win32u.dll to bypass
// kernel trap / SIGSYS dispatch when POCKETNT_FAST_SYSCALL is not "0".
void patch_syscall_stubs(u64 base, const ImageInfo& img, const std::u16string& nt_path);

}  // namespace pn
