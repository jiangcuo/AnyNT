#pragma once
#include "../../../driver/common/hevc_proto.hpp"
#include "../nt.hpp"

namespace pn::win32k {

// Handles D3DKMTEscape requests with hevc::Escape::kMagic ("HEVC").
// Implemented using Apple VideoToolbox on macOS Apple Silicon (via a clean posix_spawn worker so
// forked AnyNT guest processes retain full Mach XPC access to VTDecoderXPCService) and a stub on Linux.
NTSTATUS hevc_escape(::hevc::Escape& e);

#if defined(__APPLE__)
// Entry point for `anynt --hevc-worker <sock_fd> <shm_fd>`.
int hevc_worker_main(int argc, char** argv);
#endif

}  // namespace pn::win32k
