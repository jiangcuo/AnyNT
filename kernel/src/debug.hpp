// Debugging aids that work on the program's code. See debug.cpp.
#pragma once
#if defined(__APPLE__)
#include <sys/ucontext.h>
#else
#include <ucontext.h>
#endif
#include <unistd.h>

#include <string>

#include "nt.hpp"

namespace pn {

void debug_image_mapped(const std::string& path, u64 base);
bool debug_breakpoint(ucontext_t* uc);  // true if it was one of ours, and handled
#if defined(POCKETNT_X64_GUEST) || defined(POCKETNT_DARWIN_A64JIT)
// Resolves an address to "module.dll+0xRVA" for crash / trace diagnostics.
std::string debug_format_address(u64 addr);
#endif

}  // namespace pn
