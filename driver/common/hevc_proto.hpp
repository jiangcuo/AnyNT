// Host hardware H.265/HEVC decode escape protocol shared between the Windows guest MFT
// (driver/hevc/hevcdecoder.dll) and the AnyNT kernel backend (kernel/src/win32k/hevc_vt.cpp).
//
// Transport: gdi32!D3DKMTEscape with Type=0 (D3DKMT_ESCAPE_DRIVERPRIVATE), hAdapter=hevc::kAdapter,
// pPrivateDriverData=&hevc::Escape, PrivateDriverDataSize=sizeof(hevc::Escape).
// Because D3DKMTEscape is already permitted inside Chromium/Edge's locked-down GPU sandbox and
// handled directly in NtGdiDdDDIEscape, this works regardless of sandbox token or POCKETNT_GPU.
#pragma once
#include <stdint.h>

namespace hevc {

constexpr uint32_t kAdapter = 0x40000080u;  // matches gpu::kGpuAdapter (NtGdiDdDDIEscape also accepts 0 / software adapter)

enum Op : uint32_t {
    Probe = 1,      // Query host hardware HEVC capability (sets flags: kCapAvailable | kCapMain10)
    Create = 2,     // Create decoder session -> out: handle
    Destroy = 3,    // Destroy decoder session (in: handle)
    Flush = 4,      // Discard queued/pending frames and reset reorder state (keeps cached VPS/SPS/PPS)
    Drain = 5,      // Wait for all in-flight frames and release all reordered frames for PopFrame
    Configure = 6,  // Optional: feed Annex-B parameter sets or ISO/IEC 14496-15 hvcC extradata (in_ptr, in_size)
    Decode = 7,     // Feed one Annex-B (or HVCC) access unit (in_ptr, in_size, pts, duration)
    PopFrame = 8,   // Peek (out_ptr==0) or pop (out_ptr!=0) next display-ordered NV12/P010 frame
};

enum Status : uint32_t {
    Ok = 0,
    NeedMoreData = 1,
    InvalidHandle = 2,
    Unsupported = 3,
    DecodeError = 4,
    BufferTooSmall = 5,
    InvalidParam = 6,
};

// Bitmask returned in Escape::flags
constexpr uint32_t kCapAvailable = 1u << 0;      // Probe: hardware HEVC Main (8-bit NV12) available
constexpr uint32_t kCapMain10 = 1u << 1;         // Probe: hardware HEVC Main10 (10-bit P010) available
constexpr uint32_t kFlagFormatChanged = 1u << 0; // Decode/PopFrame: coded size, crop, or bit_depth changed
constexpr uint32_t kFlagKeyFrame = 1u << 1;      // PopFrame: decoded frame is an IRAP/IDR keyframe

// Fixed-size POD request/response structure identical across ARM64, x86_64, and x86.
struct Escape {
    static constexpr uint32_t kMagic = 0x43564548u;  // "HEVC"
    static constexpr uint32_t kVersion = 1u;

    uint32_t magic;        // in: kMagic
    uint32_t version;      // in: kVersion
    uint32_t op;           // in: hevc::Op
    uint32_t handle;       // in/out: session handle (out for Create, in for all others except Probe)

    uint32_t status;       // out: hevc::Status
    uint32_t flags;        // in/out: kCap* (Probe) or kFlag* (Decode/PopFrame)
    uint32_t ready_frames; // out: number of display-ordered frames ready to PopFrame right now
    uint32_t has_frame;    // out (PopFrame): 1 if a frame is available (and copied when out_ptr!=0), else 0

    uint64_t in_ptr;       // in (Configure/Decode): guest virtual address of bitstream/extradata bytes
    uint32_t in_size;      // in (Configure/Decode): byte length of input buffer
    uint32_t reserved0;

    uint64_t out_ptr;      // in (PopFrame): 0 to peek metadata without popping; non-zero to pop & copy Y+UV
    uint32_t out_capacity; // in (PopFrame): capacity in bytes at out_ptr
    uint32_t out_size;     // out (PopFrame): required/written byte size = y_stride*height + uv_stride*((height+1)/2)

    int64_t pts;           // in (Decode) / out (PopFrame): opaque sample_time (Edge bitstream_buffer_id)
    int64_t duration;      // in (Decode) / out (PopFrame): sample_duration

    uint32_t width;        // out: coded luma width (pixels)
    uint32_t height;       // out: coded luma height (pixels)
    uint32_t crop_left;    // out: visible display rect left (inclusive, pixels)
    uint32_t crop_top;     // out: visible display rect top (inclusive, pixels)
    uint32_t crop_right;   // out: visible display rect right (exclusive, pixels; == width if uncropped)
    uint32_t crop_bottom;  // out: visible display rect bottom (exclusive, pixels; == height if uncropped)

    uint32_t bit_depth;    // out: 8 (DXGI_FORMAT_NV12) or 10 (DXGI_FORMAT_P010, MSB-aligned 16-bit samples)
    uint32_t y_stride;     // in/out (PopFrame): 0 => tightly packed ((width+1)&~1)*bpc; else caller row pitch in bytes
    uint32_t uv_stride;    // in/out (PopFrame): 0 => same as y_stride; UV plane starts at out_ptr + y_stride * height
    uint32_t color_info;   // out: bits[0..7]=colour_primaries, [8..15]=transfer_chars, [16..23]=matrix_coeffs, [24]=full_range
    uint32_t reserved1;
    uint32_t reserved2;
};

static_assert(sizeof(Escape) == 128, "hevc::Escape layout must stay fixed at 128 bytes");

}  // namespace hevc
