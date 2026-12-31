// Apple Silicon hardware H.265/HEVC (8-bit Main NV12 + 10-bit Main10 P010) decoder backend
// via macOS VideoToolbox.framework, exposed to the Windows guest MFT (hevcdecoder.dll) over
// D3DKMTEscape (driver/common/hevc_proto.hpp).
//
// Architectural note (macOS XPC / fork()):
// Every AnyNT guest process (both the standalone root forked by session.cpp:launch() and child
// processes forked from the zygote) is a fork()-without-exec() process, which cannot perform
// Mach bootstrap lookups for com.apple.coremedia.videodecoder (VTDecoderXPCService returns -12911).
// Therefore, on first hevc::Create, the macOS host lazily spawns `anynt --hevc-worker <sock> <shm>`
// via posix_spawn() with POSIX_SPAWN_CLOEXEC_DEFAULT (inheriting ZERO session/liveness/zygote fds).
// The exec'd worker has a fresh Mach bootstrap port for full Apple Silicon hardware HEVC decoding,
// exchanges 128-byte hevc::Escape frames over a Unix socketpair + 64 MiB zero-copy shared memory,
// and exits immediately on socket EOF when its parent guest process terminates.
//
// VideoToolbox decodes HEVC B-frames in decode order; this module parses SPS/PPS + slice header
// PicOrderCntVal (ITU-T H.265 8.3.1) to reorder output frames into exact display order while
// preserving each frame's opaque sample_time (Edge's bitstream_buffer_id) and sample_duration.
#include "hevc_vt.hpp"

#include "../log.hpp"
#include "../vm.hpp"

#if !defined(__APPLE__)

namespace pn::win32k {

NTSTATUS hevc_escape(::hevc::Escape& e) {
    if (e.version != ::hevc::Escape::kVersion) {
        e.status = ::hevc::InvalidParam;
        return st::SUCCESS;
    }
    if (e.op == ::hevc::Probe) {
        e.flags = 0;
        e.status = ::hevc::Ok;
        return st::SUCCESS;
    }
    e.status = ::hevc::Unsupported;
    return st::SUCCESS;
}

}  // namespace pn::win32k

#else  // defined(__APPLE__)

#include <CoreFoundation/CoreFoundation.h>
#include <CoreMedia/CoreMedia.h>
#include <CoreVideo/CoreVideo.h>
#include <VideoToolbox/VideoToolbox.h>

#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "../os_compat.hpp"

extern char** environ;

namespace pn::win32k {

namespace {

constexpr size_t kHevcShmSize = 64u << 20;  // 64 MiB sparse shared buffer (fits up to 8K 10-bit P010)

static bool send_all(int fd, const void* buf, size_t n) {
    const auto* p = static_cast<const uint8_t*>(buf);
    size_t sent = 0;
    while (sent < n) {
        ssize_t k = ::send(fd, p + sent, n - sent, 0);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        sent += static_cast<size_t>(k);
    }
    return true;
}

static bool recv_all(int fd, void* buf, size_t n) {
    auto* p = static_cast<uint8_t*>(buf);
    size_t got = 0;
    while (got < n) {
        ssize_t k = ::recv(fd, p + got, n - got, 0);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        got += static_cast<size_t>(k);
    }
    return true;
}

// ---- Bitstream helpers (Annex-B, hvcC, RBSP, Exp-Golomb, SPS/PPS/Slice POC) ----

struct NalSlice {
    const uint8_t* data;
    size_t size;
    uint8_t type;
    uint8_t temporal_id;
};

static bool has_annexb_start_code(const uint8_t* d, size_t n) {
    const size_t limit = std::min<size_t>(n, 1024);
    for (size_t i = 0; i + 3 <= limit; ++i) {
        if (d[i] == 0 && d[i + 1] == 0 && (d[i + 2] == 1 || (i + 3 < n && d[i + 2] == 0 && d[i + 3] == 1)))
            return true;
    }
    return false;
}

static void split_annexb(const uint8_t* d, size_t n, std::vector<NalSlice>& out) {
    std::vector<std::pair<size_t, size_t>> starts;  // (start_code_pos, payload_pos)
    for (size_t i = 0; i + 3 <= n; ++i) {
        if (d[i] == 0 && d[i + 1] == 0) {
            if (d[i + 2] == 1) {
                starts.emplace_back(i, i + 3);
                i += 2;
            } else if (i + 3 < n && d[i + 2] == 0 && d[i + 3] == 1) {
                starts.emplace_back(i, i + 4);
                i += 3;
            }
        }
    }
    for (size_t k = 0; k < starts.size(); ++k) {
        size_t s = starts[k].second;
        size_t e = (k + 1 < starts.size()) ? starts[k + 1].first : n;
        while (e > s && d[e - 1] == 0) --e;
        if (e - s >= 2) {
            uint8_t type = (d[s] >> 1) & 0x3Fu;
            uint8_t tid = d[s + 1] & 0x07u;
            out.push_back({d + s, e - s, type, tid > 0 ? uint8_t(tid - 1) : uint8_t(0)});
        }
    }
}

static void split_length_prefixed(const uint8_t* d, size_t n, uint8_t len_bytes, std::vector<NalSlice>& out) {
    if (len_bytes < 1 || len_bytes > 4) len_bytes = 4;
    size_t pos = 0;
    while (pos + len_bytes <= n) {
        uint32_t len = 0;
        for (uint8_t b = 0; b < len_bytes; ++b) len = (len << 8) | d[pos + b];
        pos += len_bytes;
        if (len == 0 || pos + len > n) break;
        if (len >= 2) {
            uint8_t type = (d[pos] >> 1) & 0x3Fu;
            uint8_t tid = d[pos + 1] & 0x07u;
            out.push_back({d + pos, len, type, tid > 0 ? uint8_t(tid - 1) : uint8_t(0)});
        }
        pos += len;
    }
}

static std::vector<uint8_t> nal_to_rbsp(const uint8_t* d, size_t n) {
    std::vector<uint8_t> rbsp;
    if (n <= 2) return rbsp;
    rbsp.reserve(n - 2);
    size_t zeros = 0;
    for (size_t i = 2; i < n; ++i) {
        uint8_t b = d[i];
        if (zeros == 2 && b == 3) {
            zeros = 0;
            continue;  // emulation_prevention_three_byte
        }
        rbsp.push_back(b);
        zeros = (b == 0) ? (zeros + 1) : 0;
    }
    return rbsp;
}

class BitReader {
public:
    BitReader(const uint8_t* d, size_t n) : data_(d), bits_(n * 8) {}
    bool ok() const { return !err_; }

    uint32_t read_bits(uint32_t count) {
        if (count == 0) return 0;
        if (count > 32 || pos_ + count > bits_) {
            err_ = true;
            return 0;
        }
        uint32_t v = 0;
        for (uint32_t i = 0; i < count; ++i) {
            size_t bi = pos_ >> 3;
            uint32_t shift = 7u - uint32_t(pos_ & 7u);
            v = (v << 1) | ((data_[bi] >> shift) & 1u);
            ++pos_;
        }
        return v;
    }
    uint32_t read_bit() { return read_bits(1); }
    void skip_bits(uint32_t count) {
        if (pos_ + count > bits_) {
            err_ = true;
            pos_ = bits_;
            return;
        }
        pos_ += count;
    }
    uint32_t read_ue() {
        uint32_t zeros = 0;
        while (pos_ < bits_ && read_bit() == 0) {
            if (++zeros > 31) {
                err_ = true;
                return 0;
            }
        }
        if (err_) return 0;
        if (zeros == 0) return 0;
        uint32_t suffix = read_bits(zeros);
        return ((1u << zeros) - 1u) + suffix;
    }

private:
    const uint8_t* data_;
    size_t bits_;
    size_t pos_ = 0;
    bool err_ = false;
};

struct SpsInfo {
    bool valid = false;
    uint32_t id = 0;
    uint32_t general_profile_idc = 1;
    uint32_t chroma_format_idc = 1;
    bool separate_colour_plane_flag = false;
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t crop_left = 0;
    uint32_t crop_top = 0;
    uint32_t crop_right = 0;
    uint32_t crop_bottom = 0;
    uint32_t bit_depth = 8;
    uint32_t log2_max_poc_lsb = 8;
    uint32_t max_num_reorder_pics = 0;
};

struct PpsInfo {
    bool valid = false;
    uint32_t id = 0;
    uint32_t sps_id = 0;
    bool output_flag_present_flag = false;
    uint32_t num_extra_slice_header_bits = 0;
};

static bool parse_sps(const uint8_t* nal, size_t n, SpsInfo& out) {
    auto rbsp = nal_to_rbsp(nal, n);
    BitReader br(rbsp.data(), rbsp.size());
    br.skip_bits(4);  // sps_video_parameter_set_id
    uint32_t max_sub_layers_minus1 = br.read_bits(3);
    br.skip_bits(1);  // sps_temporal_id_nesting_flag

    br.skip_bits(2);  // general_profile_space
    br.skip_bits(1);  // general_tier_flag
    uint32_t profile_idc = br.read_bits(5);
    br.skip_bits(32);  // general_profile_compatibility_flag
    br.skip_bits(48);  // general_constraint_indicator_flags
    br.skip_bits(8);   // general_level_idc

    bool sub_prof[8] = {}, sub_lvl[8] = {};
    if (max_sub_layers_minus1 > 7) return false;
    for (uint32_t i = 0; i < max_sub_layers_minus1; ++i) {
        sub_prof[i] = br.read_bit() != 0;
        sub_lvl[i] = br.read_bit() != 0;
    }
    if (max_sub_layers_minus1 > 0) {
        for (uint32_t i = max_sub_layers_minus1; i < 8; ++i) br.skip_bits(2);
    }
    for (uint32_t i = 0; i < max_sub_layers_minus1; ++i) {
        if (sub_prof[i]) br.skip_bits(88);
        if (sub_lvl[i]) br.skip_bits(8);
    }

    uint32_t sps_id = br.read_ue();
    uint32_t chroma_fmt = br.read_ue();
    bool sep_plane = (chroma_fmt == 3) ? (br.read_bit() != 0) : false;
    uint32_t width = br.read_ue();
    uint32_t height = br.read_ue();
    uint32_t conf_flag = br.read_bit();
    uint32_t cl = 0, cr = 0, ct = 0, cb = 0;
    if (conf_flag) {
        cl = br.read_ue();
        cr = br.read_ue();
        ct = br.read_ue();
        cb = br.read_ue();
    }
    uint32_t bd_luma_m8 = br.read_ue();
    (void)br.read_ue();  // bit_depth_chroma_minus8
    uint32_t log2_max_poc_m4 = br.read_ue();
    uint32_t sub_layer_ordering = br.read_bit();
    uint32_t max_reorder = 0;
    for (uint32_t i = sub_layer_ordering ? 0 : max_sub_layers_minus1; i <= max_sub_layers_minus1; ++i) {
        (void)br.read_ue();  // sps_max_dec_pic_buffering_minus1
        max_reorder = br.read_ue();
        (void)br.read_ue();  // sps_max_latency_increase_plus1
    }
    if (!br.ok() || width == 0 || height == 0 || sps_id >= 16) return false;

    uint32_t sub_w = (chroma_fmt == 1 || chroma_fmt == 2) ? 2u : 1u;
    uint32_t sub_h = (chroma_fmt == 1) ? 2u : 1u;
    uint32_t left = cl * sub_w;
    uint32_t right = (cr * sub_w < width) ? (width - cr * sub_w) : width;
    uint32_t top = ct * sub_h;
    uint32_t bottom = (cb * sub_h < height) ? (height - cb * sub_h) : height;
    if (left >= right) { left = 0; right = width; }
    if (top >= bottom) { top = 0; bottom = height; }

    out.valid = true;
    out.id = sps_id;
    out.general_profile_idc = profile_idc;
    out.chroma_format_idc = chroma_fmt;
    out.separate_colour_plane_flag = sep_plane;
    out.width = width;
    out.height = height;
    out.crop_left = left;
    out.crop_top = top;
    out.crop_right = right;
    out.crop_bottom = bottom;
    out.bit_depth = (bd_luma_m8 > 0 || profile_idc == 2) ? 10u : 8u;
    out.log2_max_poc_lsb = std::clamp(log2_max_poc_m4 + 4u, 4u, 16u);
    out.max_num_reorder_pics = std::min(max_reorder, 8u);
    return true;
}

static bool parse_pps(const uint8_t* nal, size_t n, PpsInfo& out) {
    auto rbsp = nal_to_rbsp(nal, n);
    BitReader br(rbsp.data(), rbsp.size());
    uint32_t pps_id = br.read_ue();
    uint32_t sps_id = br.read_ue();
    (void)br.read_bit();  // dependent_slice_segments_enabled_flag
    bool output_flag = br.read_bit() != 0;
    uint32_t extra_bits = br.read_bits(3);
    if (!br.ok() || pps_id >= 64 || sps_id >= 16) return false;
    out.valid = true;
    out.id = pps_id;
    out.sps_id = sps_id;
    out.output_flag_present_flag = output_flag;
    out.num_extra_slice_header_bits = extra_bits;
    return true;
}

static uint32_t extract_color_info(CMVideoFormatDescriptionRef fmt) {
    if (!fmt) return 0;
    uint32_t primaries = 1, transfer = 1, matrix = 1, full_range = 0;  // default BT.709 limited
    if (CFPropertyListRef p = CMFormatDescriptionGetExtension(fmt, kCMFormatDescriptionExtension_ColorPrimaries)) {
        if (CFEqual(p, kCMFormatDescriptionColorPrimaries_ITU_R_709_2)) primaries = 1;
        else if (CFEqual(p, kCMFormatDescriptionColorPrimaries_SMPTE_C)) primaries = 6;
        else if (CFEqual(p, kCMFormatDescriptionColorPrimaries_EBU_3213)) primaries = 5;
        else if (CFEqual(p, kCMFormatDescriptionColorPrimaries_ITU_R_2020)) primaries = 9;
        else if (CFEqual(p, kCMFormatDescriptionColorPrimaries_P3_D65)) primaries = 12;
    }
    if (CFPropertyListRef t = CMFormatDescriptionGetExtension(fmt, kCMFormatDescriptionExtension_TransferFunction)) {
        if (CFEqual(t, kCMFormatDescriptionTransferFunction_ITU_R_709_2)) transfer = 1;
        else if (CFEqual(t, kCMFormatDescriptionTransferFunction_SMPTE_240M_1995)) transfer = 7;
        else if (CFEqual(t, kCMFormatDescriptionTransferFunction_Linear)) transfer = 8;
        else if (CFEqual(t, kCMFormatDescriptionTransferFunction_ITU_R_2020)) transfer = 14;
        else if (CFEqual(t, kCMFormatDescriptionTransferFunction_SMPTE_ST_2084_PQ)) transfer = 16;
        else if (CFEqual(t, kCMFormatDescriptionTransferFunction_ITU_R_2100_HLG)) transfer = 18;
    }
    if (CFPropertyListRef m = CMFormatDescriptionGetExtension(fmt, kCMFormatDescriptionExtension_YCbCrMatrix)) {
        if (CFEqual(m, kCMFormatDescriptionYCbCrMatrix_ITU_R_709_2)) matrix = 1;
        else if (CFEqual(m, kCMFormatDescriptionYCbCrMatrix_ITU_R_601_4)) matrix = 6;
        else if (CFEqual(m, kCMFormatDescriptionYCbCrMatrix_ITU_R_2020)) matrix = 9;
    }
    if (CFPropertyListRef r = CMFormatDescriptionGetExtension(fmt, kCMFormatDescriptionExtension_FullRangeVideo)) {
        if (CFGetTypeID(r) == CFBooleanGetTypeID() && CFBooleanGetValue(static_cast<CFBooleanRef>(r)))
            full_range = 1;
    }
    return (primaries & 0xFFu) | ((transfer & 0xFFu) << 8) | ((matrix & 0xFFu) << 16) | (full_range << 24);
}

// ---- Worker-side VideoToolbox Decoder Session ----

struct DecodedFrame {
    uint64_t epoch = 0;
    int32_t poc = 0;
    uint64_t decode_seq = 0;
    int64_t pts = 0;
    int64_t duration = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t crop_left = 0;
    uint32_t crop_top = 0;
    uint32_t crop_right = 0;
    uint32_t crop_bottom = 0;
    uint32_t bit_depth = 8;
    uint32_t color_info = 0;
    bool keyframe = false;
    CVPixelBufferRef pb = nullptr;
};

struct FrameTag {
    uint64_t epoch = 0;
    int32_t poc = 0;
    uint64_t decode_seq = 0;
    int64_t pts = 0;
    int64_t duration = 0;
    uint32_t crop_left = 0;
    uint32_t crop_top = 0;
    uint32_t crop_right = 0;
    uint32_t crop_bottom = 0;
    uint32_t bit_depth = 8;
    uint32_t color_info = 0;
    bool keyframe = false;
};

struct Session {
    std::mutex cb_mu;  // guards `queue` & `discard_callbacks` inside VT callback

    std::vector<uint8_t> vps, sps_raw, pps_raw;
    std::vector<uint8_t> active_vps, active_sps, active_pps;
    SpsInfo sps_table[16]{};
    PpsInfo pps_table[64]{};
    SpsInfo cur_sps{};
    uint8_t hvcc_nal_len_bytes = 4;
    bool hvcc_configured = false;

    CMVideoFormatDescriptionRef fmt = nullptr;
    VTDecompressionSessionRef vt = nullptr;
    uint32_t vt_bit_depth = 0;
    uint32_t color_info = 0;

    uint64_t current_epoch = 0;
    uint64_t next_decode_seq = 0;
    int32_t prev_poc_msb = 0;
    int32_t prev_poc_lsb = 0;
    bool has_decoded_any = false;
    bool draining = false;
    bool discard_callbacks = false;

    std::vector<DecodedFrame> queue;

    uint32_t last_w = 0, last_h = 0, last_bd = 0;
    uint32_t last_cl = 0, last_ct = 0, last_cr = 0, last_cb = 0;
    uint32_t last_dec_w = 0, last_dec_h = 0, last_dec_bd = 0;

    std::vector<uint8_t> hvcc_buf;

    ~Session() {
        destroy_vt();
        clear_queue();
    }

    void destroy_vt() {
        if (vt) {
            {
                std::lock_guard lk(cb_mu);
                discard_callbacks = true;
            }
            VTDecompressionSessionWaitForAsynchronousFrames(vt);
            VTDecompressionSessionInvalidate(vt);
            CFRelease(vt);
            vt = nullptr;
            {
                std::lock_guard lk(cb_mu);
                discard_callbacks = false;
            }
        }
        if (fmt) {
            CFRelease(fmt);
            fmt = nullptr;
        }
        vt_bit_depth = 0;
    }

    void clear_queue() {
        std::lock_guard lk(cb_mu);
        for (auto& f : queue) {
            if (f.pb) CVPixelBufferRelease(f.pb);
        }
        queue.clear();
    }

    static void vt_callback(void* refcon, void* src_refcon, OSStatus status, VTDecodeInfoFlags info_flags,
                            CVImageBufferRef image_buf, CMTime, CMTime) {
        auto* self = static_cast<Session*>(refcon);
        std::unique_ptr<FrameTag> tag(static_cast<FrameTag*>(src_refcon));
        if (status != noErr || !image_buf || (info_flags & kVTDecodeInfo_FrameDropped)) {
            if (status != noErr) {
                std::fprintf(stderr, "[hevc-worker] VT decode callback status=%d flags=0x%x\n",
                             int(status), unsigned(info_flags));
            }
            return;
        }
        std::lock_guard lk(self->cb_mu);
        if (self->discard_callbacks) return;

        CVPixelBufferRef pb = static_cast<CVPixelBufferRef>(image_buf);
        CVPixelBufferRetain(pb);

        uint32_t w = static_cast<uint32_t>(CVPixelBufferGetWidth(pb));
        uint32_t h = static_cast<uint32_t>(CVPixelBufferGetHeight(pb));
        OSType pf = CVPixelBufferGetPixelFormatType(pb);
        uint32_t bd = (pf == kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange ||
                       pf == kCVPixelFormatType_420YpCbCr10BiPlanarFullRange)
                          ? 10u
                          : 8u;

        DecodedFrame f{};
        if (tag) {
            f.epoch = tag->epoch;
            f.poc = tag->poc;
            f.decode_seq = tag->decode_seq;
            f.pts = tag->pts;
            f.duration = tag->duration;
            f.crop_left = tag->crop_left;
            f.crop_top = tag->crop_top;
            f.crop_right = tag->crop_right;
            f.crop_bottom = tag->crop_bottom;
            f.color_info = tag->color_info;
            f.keyframe = tag->keyframe;
        }
        f.width = w;
        f.height = h;
        f.bit_depth = bd;
        if (f.crop_right == 0 || f.crop_right > w) f.crop_right = w;
        if (f.crop_bottom == 0 || f.crop_bottom > h) f.crop_bottom = h;
        if (f.crop_left >= f.crop_right) f.crop_left = 0;
        if (f.crop_top >= f.crop_bottom) f.crop_top = 0;
        f.pb = pb;

        auto pos = std::lower_bound(self->queue.begin(), self->queue.end(), f,
                                    [](const DecodedFrame& a, const DecodedFrame& b) {
                                        if (a.epoch != b.epoch) return a.epoch < b.epoch;
                                        if (a.poc != b.poc) return a.poc < b.poc;
                                        return a.decode_seq < b.decode_seq;
                                    });
        self->queue.insert(pos, f);
    }

    bool ensure_vt_session() {
        if (vps.empty() || sps_raw.empty() || pps_raw.empty()) return false;
        if (vt && vps == active_vps && sps_raw == active_sps && pps_raw == active_pps) return true;

        if (vt) {
            VTDecompressionSessionWaitForAsynchronousFrames(vt);
            if (has_decoded_any) ++current_epoch;
            VTDecompressionSessionInvalidate(vt);
            CFRelease(vt);
            vt = nullptr;
        }
        if (fmt) {
            CFRelease(fmt);
            fmt = nullptr;
        }

        const uint8_t* ps_ptrs[3] = {vps.data(), sps_raw.data(), pps_raw.data()};
        size_t ps_sizes[3] = {vps.size(), sps_raw.size(), pps_raw.size()};
        OSStatus st_fmt = CMVideoFormatDescriptionCreateFromHEVCParameterSets(
            kCFAllocatorDefault, 3, ps_ptrs, ps_sizes, 4, nullptr, &fmt);
        if (st_fmt != noErr || !fmt) {
            std::fprintf(stderr, "[hevc-worker] CMVideoFormatDescriptionCreateFromHEVCParameterSets failed: %d\n", int(st_fmt));
            return false;
        }
        color_info = extract_color_info(fmt);

        if (!cur_sps.valid) {
            CMVideoDimensions dim = CMVideoFormatDescriptionGetDimensions(fmt);
            if (dim.width > 0 && dim.height > 0) {
                cur_sps.width = static_cast<uint32_t>(dim.width);
                cur_sps.height = static_cast<uint32_t>(dim.height);
                cur_sps.crop_left = 0;
                cur_sps.crop_top = 0;
                cur_sps.crop_right = cur_sps.width;
                cur_sps.crop_bottom = cur_sps.height;
            }
        }

        bool is_10bit = (cur_sps.bit_depth > 8);
        OSType pixfmt = is_10bit ? kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange
                                 : kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;
        CFNumberRef pf_num = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &pixfmt);
        const void* dk[] = {kCVPixelBufferPixelFormatTypeKey};
        const void* dv[] = {pf_num};
        CFDictionaryRef dst_attrs = CFDictionaryCreate(kCFAllocatorDefault, dk, dv, 1,
                                                       &kCFTypeDictionaryKeyCallBacks,
                                                       &kCFTypeDictionaryValueCallBacks);
        const void* sk[] = {kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder};
        const void* sv[] = {kCFBooleanTrue};
        CFDictionaryRef dec_spec = CFDictionaryCreate(kCFAllocatorDefault, sk, sv, 1,
                                                      &kCFTypeDictionaryKeyCallBacks,
                                                      &kCFTypeDictionaryValueCallBacks);

        VTDecompressionOutputCallbackRecord cb{vt_callback, this};
        OSStatus st_vt = VTDecompressionSessionCreate(kCFAllocatorDefault, fmt, dec_spec, dst_attrs, &cb, &vt);
        CFRelease(dec_spec);
        CFRelease(dst_attrs);
        CFRelease(pf_num);

        if (st_vt != noErr || !vt) {
            std::fprintf(stderr, "[hevc-worker] VTDecompressionSessionCreate failed: %d (10bit=%d %ux%u)\n",
                         int(st_vt), int(is_10bit), cur_sps.width, cur_sps.height);
            CFRelease(fmt);
            fmt = nullptr;
            return false;
        }
        active_vps = vps;
        active_sps = sps_raw;
        active_pps = pps_raw;
        vt_bit_depth = is_10bit ? 10u : 8u;
        return true;
    }

    void ingest_param_nal(const NalSlice& nal) {
        if (nal.type == 32) {
            vps.assign(nal.data, nal.data + nal.size);
        } else if (nal.type == 33) {
            sps_raw.assign(nal.data, nal.data + nal.size);
            SpsInfo s{};
            if (parse_sps(nal.data, nal.size, s)) {
                sps_table[s.id] = s;
                cur_sps = s;
            }
        } else if (nal.type == 34) {
            pps_raw.assign(nal.data, nal.data + nal.size);
            PpsInfo p{};
            if (parse_pps(nal.data, nal.size, p)) {
                pps_table[p.id] = p;
            }
        }
    }

    void ingest_hvcc(const uint8_t* d, size_t n) {
        if (n < 23 || d[0] != 1) return;
        hvcc_nal_len_bytes = static_cast<uint8_t>((d[21] & 0x03u) + 1u);
        hvcc_configured = true;
        uint8_t num_arrays = d[22];
        size_t pos = 23;
        for (uint8_t a = 0; a < num_arrays && pos + 3 <= n; ++a) {
            uint8_t nal_type = d[pos] & 0x3Fu;
            uint16_t count = static_cast<uint16_t>((d[pos + 1] << 8) | d[pos + 2]);
            pos += 3;
            for (uint16_t k = 0; k < count && pos + 2 <= n; ++k) {
                uint16_t len = static_cast<uint16_t>((d[pos] << 8) | d[pos + 1]);
                pos += 2;
                if (pos + len > n) return;
                if (len >= 2) {
                    NalSlice ns{d + pos, len, nal_type, 0};
                    ingest_param_nal(ns);
                }
                pos += len;
            }
        }
    }

    uint32_t count_ready_locked() const {
        if (queue.empty()) return 0;
        if (draining) return static_cast<uint32_t>(queue.size());
        uint32_t ready = 0;
        while (ready < queue.size() && queue[ready].epoch < current_epoch) ++ready;
        if (ready > 0) return ready;
        uint32_t limit = cur_sps.valid ? cur_sps.max_num_reorder_pics : 0u;
        if (queue.size() > limit) return static_cast<uint32_t>(queue.size() - limit);
        return 0;
    }

    bool frame_format_changed(const DecodedFrame& f) const {
        return f.width != last_w || f.height != last_h || f.bit_depth != last_bd ||
               f.crop_left != last_cl || f.crop_top != last_ct ||
               f.crop_right != last_cr || f.crop_bottom != last_cb;
    }

    void fill_sps_info(::hevc::Escape& e) {
        if (cur_sps.valid) {
            e.width = cur_sps.width;
            e.height = cur_sps.height;
            e.crop_left = cur_sps.crop_left;
            e.crop_top = cur_sps.crop_top;
            e.crop_right = cur_sps.crop_right;
            e.crop_bottom = cur_sps.crop_bottom;
            e.bit_depth = cur_sps.bit_depth;
            e.color_info = color_info;
            if (cur_sps.width != last_dec_w || cur_sps.height != last_dec_h || cur_sps.bit_depth != last_dec_bd) {
                e.flags |= ::hevc::kFlagFormatChanged;
                last_dec_w = cur_sps.width;
                last_dec_h = cur_sps.height;
                last_dec_bd = cur_sps.bit_depth;
            }
        }
    }

    bool compute_slice_poc(const NalSlice& nal, int32_t& out_poc, bool& out_keyframe) {
        auto rbsp = nal_to_rbsp(nal.data, nal.size);
        BitReader br(rbsp.data(), rbsp.size());
        uint32_t first_slice = br.read_bit();
        if (!br.ok() || !first_slice) return false;
        if (nal.type >= 16 && nal.type <= 23) (void)br.read_bit();  // no_output_of_prior_pics_flag
        uint32_t pps_id = br.read_ue();
        if (!br.ok() || pps_id >= 64) return false;

        const PpsInfo& pps = pps_table[pps_id];
        const SpsInfo& sps = (pps.valid && pps.sps_id < 16 && sps_table[pps.sps_id].valid)
                                 ? sps_table[pps.sps_id]
                                 : cur_sps;
        if (sps.valid) cur_sps = sps;

        bool is_idr_or_bla = (nal.type >= 16 && nal.type <= 20);
        if (is_idr_or_bla) {
            if (has_decoded_any) ++current_epoch;
            prev_poc_msb = 0;
            prev_poc_lsb = 0;
            out_poc = 0;
            out_keyframe = true;
            return true;
        }
        out_keyframe = (nal.type == 21);  // CRA
        if (!pps.valid || !sps.valid) {
            out_poc = static_cast<int32_t>(next_decode_seq);
            return true;
        }
        br.skip_bits(pps.num_extra_slice_header_bits);
        (void)br.read_ue();  // slice_type
        if (pps.output_flag_present_flag) (void)br.read_bit();
        if (sps.separate_colour_plane_flag) br.skip_bits(2);
        uint32_t poc_lsb = br.read_bits(sps.log2_max_poc_lsb);
        if (!br.ok()) {
            out_poc = static_cast<int32_t>(next_decode_seq);
            return true;
        }

        int32_t max_lsb = 1 << sps.log2_max_poc_lsb;
        int32_t lsb = static_cast<int32_t>(poc_lsb);
        int32_t poc_msb = prev_poc_msb;
        if (lsb < prev_poc_lsb && (prev_poc_lsb - lsb) >= (max_lsb / 2))
            poc_msb = prev_poc_msb + max_lsb;
        else if (lsb > prev_poc_lsb && (lsb - prev_poc_lsb) > (max_lsb / 2))
            poc_msb = prev_poc_msb - max_lsb;
        out_poc = poc_msb + lsb;

        bool skip_prev = (nal.type == 0 || nal.type == 2 || nal.type == 4 ||
                          nal.type == 6 || nal.type == 8 || nal.type == 9);
        if (nal.temporal_id == 0 && !skip_prev) {
            prev_poc_msb = poc_msb;
            prev_poc_lsb = lsb;
        }
        return true;
    }

    void do_configure(::hevc::Escape& e, const uint8_t* shm, size_t shm_size) {
        e.flags = 0;
        if (e.in_size == 0 || e.in_size > shm_size) {
            e.status = ::hevc::InvalidParam;
            return;
        }
        if (has_annexb_start_code(shm, e.in_size)) {
            std::vector<NalSlice> nals;
            split_annexb(shm, e.in_size, nals);
            for (const auto& nal : nals) ingest_param_nal(nal);
        } else {
            ingest_hvcc(shm, e.in_size);
        }
        if (!vps.empty() && !sps_raw.empty() && !pps_raw.empty()) ensure_vt_session();
        fill_sps_info(e);
        {
            std::lock_guard clk(cb_mu);
            e.ready_frames = count_ready_locked();
        }
        e.status = ::hevc::Ok;
    }

    void do_decode(::hevc::Escape& e, const uint8_t* shm, size_t shm_size) {
        e.flags = 0;
        draining = false;
        if (e.in_size == 0 || e.in_size > shm_size) {
            e.status = ::hevc::InvalidParam;
            return;
        }

        std::vector<NalSlice> nals;
        if (has_annexb_start_code(shm, e.in_size)) {
            split_annexb(shm, e.in_size, nals);
        } else if (hvcc_configured) {
            split_length_prefixed(shm, e.in_size, hvcc_nal_len_bytes, nals);
        } else {
            split_length_prefixed(shm, e.in_size, 4, nals);
        }

        std::vector<NalSlice> vcl_nals;
        for (const auto& nal : nals) {
            if (nal.type == 32 || nal.type == 33 || nal.type == 34) {
                ingest_param_nal(nal);
            } else if (nal.type < 32) {
                vcl_nals.push_back(nal);
            }
        }

        if (vcl_nals.empty()) {
            if (!vps.empty() && !sps_raw.empty() && !pps_raw.empty()) ensure_vt_session();
            fill_sps_info(e);
            std::lock_guard clk(cb_mu);
            e.ready_frames = count_ready_locked();
            e.status = ::hevc::Ok;
            return;
        }

        if (!ensure_vt_session()) {
            e.status = (vps.empty() || sps_raw.empty() || pps_raw.empty()) ? ::hevc::NeedMoreData : ::hevc::DecodeError;
            std::lock_guard clk(cb_mu);
            e.ready_frames = count_ready_locked();
            return;
        }

        int32_t poc = static_cast<int32_t>(next_decode_seq);
        bool keyframe = false;
        for (const auto& nal : vcl_nals) {
            if (compute_slice_poc(nal, poc, keyframe)) break;
        }

        size_t total_hvcc = 0;
        for (const auto& nal : vcl_nals) total_hvcc += 4 + nal.size;
        hvcc_buf.resize(total_hvcc);
        size_t off = 0;
        for (const auto& nal : vcl_nals) {
            uint32_t len = static_cast<uint32_t>(nal.size);
            hvcc_buf[off + 0] = static_cast<uint8_t>((len >> 24) & 0xFFu);
            hvcc_buf[off + 1] = static_cast<uint8_t>((len >> 16) & 0xFFu);
            hvcc_buf[off + 2] = static_cast<uint8_t>((len >> 8) & 0xFFu);
            hvcc_buf[off + 3] = static_cast<uint8_t>(len & 0xFFu);
            std::memcpy(hvcc_buf.data() + off + 4, nal.data, nal.size);
            off += 4 + nal.size;
        }

        CMBlockBufferRef bb = nullptr;
        OSStatus st_bb = CMBlockBufferCreateWithMemoryBlock(
            kCFAllocatorDefault, nullptr, hvcc_buf.size(), kCFAllocatorDefault,
            nullptr, 0, hvcc_buf.size(), 0, &bb);
        if (st_bb != noErr || !bb) {
            e.status = ::hevc::DecodeError;
            return;
        }
        CMBlockBufferReplaceDataBytes(hvcc_buf.data(), bb, 0, hvcc_buf.size());

        size_t sample_size = hvcc_buf.size();
        CMSampleBufferRef sb = nullptr;
        OSStatus st_sb = CMSampleBufferCreateReady(
            kCFAllocatorDefault, bb, fmt, 1, 0, nullptr, 1, &sample_size, &sb);
        CFRelease(bb);
        if (st_sb != noErr || !sb) {
            e.status = ::hevc::DecodeError;
            return;
        }

        auto* tag = new FrameTag{
            current_epoch, poc, next_decode_seq++,
            e.pts, e.duration,
            cur_sps.crop_left, cur_sps.crop_top, cur_sps.crop_right, cur_sps.crop_bottom,
            vt_bit_depth, color_info, keyframe,
        };
        has_decoded_any = true;

        VTDecodeInfoFlags info_flags = 0;
        OSStatus st_dec = VTDecompressionSessionDecodeFrame(vt, sb, 0, tag, &info_flags);
        CFRelease(sb);
        if (st_dec != noErr) {
            std::fprintf(stderr, "[hevc-worker] VTDecompressionSessionDecodeFrame error=%d flags=0x%x\n",
                         int(st_dec), unsigned(info_flags));
            if (st_dec == kVTInvalidSessionErr) {
                destroy_vt();
                active_vps.clear();
            }
            fill_sps_info(e);
            std::lock_guard clk(cb_mu);
            e.ready_frames = count_ready_locked();
            e.status = ::hevc::DecodeError;
            return;
        }

        fill_sps_info(e);
        {
            std::lock_guard clk(cb_mu);
            e.ready_frames = count_ready_locked();
        }
        e.status = ::hevc::Ok;
    }

    void do_flush(::hevc::Escape& e) {
        if (vt) {
            {
                std::lock_guard clk(cb_mu);
                discard_callbacks = true;
            }
            VTDecompressionSessionWaitForAsynchronousFrames(vt);
            {
                std::lock_guard clk(cb_mu);
                discard_callbacks = false;
            }
        }
        clear_queue();
        ++current_epoch;
        prev_poc_msb = 0;
        prev_poc_lsb = 0;
        has_decoded_any = false;
        draining = false;
        e.ready_frames = 0;
        e.has_frame = 0;
        e.status = ::hevc::Ok;
    }

    void do_drain(::hevc::Escape& e) {
        if (vt) VTDecompressionSessionWaitForAsynchronousFrames(vt);
        draining = true;
        std::lock_guard clk(cb_mu);
        e.ready_frames = count_ready_locked();
        e.status = ::hevc::Ok;
    }

    void do_pop_frame(::hevc::Escape& e, uint8_t* shm, size_t shm_size) {
        e.flags = 0;
        e.has_frame = 0;

        DecodedFrame f{};
        uint32_t ready_now = 0;
        {
            std::lock_guard clk(cb_mu);
            ready_now = count_ready_locked();
            if (ready_now == 0) {
                e.ready_frames = 0;
                e.has_frame = 0;
                e.status = ::hevc::Ok;
                return;
            }
            f = queue.front();
        }

        const uint32_t bpc = (f.bit_depth > 8) ? 2u : 1u;
        const uint32_t min_y_stride = ((f.width + 1u) & ~1u) * bpc;
        const uint32_t y_stride = (e.y_stride >= min_y_stride) ? e.y_stride : min_y_stride;
        const uint32_t uv_stride = (e.uv_stride >= min_y_stride) ? e.uv_stride : y_stride;
        const uint32_t uv_h = (f.height + 1u) / 2u;
        const uint64_t total64 = uint64_t(y_stride) * f.height + uint64_t(uv_stride) * uv_h;
        if (total64 > shm_size) {
            e.status = ::hevc::DecodeError;
            return;
        }
        const uint32_t total = static_cast<uint32_t>(total64);

        e.has_frame = 1;
        e.ready_frames = ready_now;
        e.width = f.width;
        e.height = f.height;
        e.crop_left = f.crop_left;
        e.crop_top = f.crop_top;
        e.crop_right = f.crop_right;
        e.crop_bottom = f.crop_bottom;
        e.bit_depth = f.bit_depth;
        e.y_stride = y_stride;
        e.uv_stride = uv_stride;
        e.out_size = total;
        e.pts = f.pts;
        e.duration = f.duration;
        e.color_info = f.color_info;
        if (frame_format_changed(f)) e.flags |= ::hevc::kFlagFormatChanged;
        if (f.keyframe) e.flags |= ::hevc::kFlagKeyFrame;

        if (e.out_ptr == 0 || e.out_capacity == 0) {
            e.status = ::hevc::Ok;
            return;
        }
        if (e.out_capacity < total) {
            e.status = ::hevc::BufferTooSmall;
            return;
        }

        // Copy Y (Plane 0) and UV (Plane 1) directly into shared memory
        CVPixelBufferLockBaseAddress(f.pb, kCVPixelBufferLock_ReadOnly);
        const auto* src_y = static_cast<const uint8_t*>(CVPixelBufferGetBaseAddressOfPlane(f.pb, 0));
        const size_t src_y_bpr = CVPixelBufferGetBytesPerRowOfPlane(f.pb, 0);
        const size_t src_y_h = CVPixelBufferGetHeightOfPlane(f.pb, 0);
        const auto* src_uv = static_cast<const uint8_t*>(CVPixelBufferGetBaseAddressOfPlane(f.pb, 1));
        const size_t src_uv_bpr = CVPixelBufferGetBytesPerRowOfPlane(f.pb, 1);
        const size_t src_uv_h = CVPixelBufferGetHeightOfPlane(f.pb, 1);

        const uint32_t y_copy_bytes = std::min<uint32_t>(f.width * bpc, static_cast<uint32_t>(src_y_bpr));
        const uint32_t y_rows = std::min<uint32_t>(f.height, static_cast<uint32_t>(src_y_h));
        if (src_y) {
            if (src_y_bpr == y_stride && y_rows == f.height) {
                std::memcpy(shm, src_y, size_t(y_stride) * f.height);
            } else {
                for (uint32_t r = 0; r < y_rows; ++r) {
                    std::memcpy(shm + size_t(r) * y_stride, src_y + size_t(r) * src_y_bpr, y_copy_bytes);
                }
            }
        }
        uint8_t* dst_uv = shm + size_t(y_stride) * f.height;
        const uint32_t uv_copy_bytes = std::min<uint32_t>(((f.width + 1u) / 2u) * 2u * bpc, static_cast<uint32_t>(src_uv_bpr));
        const uint32_t uv_rows = std::min<uint32_t>(uv_h, static_cast<uint32_t>(src_uv_h));
        if (src_uv) {
            if (src_uv_bpr == uv_stride && uv_rows == uv_h) {
                std::memcpy(dst_uv, src_uv, size_t(uv_stride) * uv_h);
            } else {
                for (uint32_t r = 0; r < uv_rows; ++r) {
                    std::memcpy(dst_uv + size_t(r) * uv_stride, src_uv + size_t(r) * src_uv_bpr, uv_copy_bytes);
                }
            }
        }
        CVPixelBufferUnlockBaseAddress(f.pb, kCVPixelBufferLock_ReadOnly);

        last_w = f.width;
        last_h = f.height;
        last_bd = f.bit_depth;
        last_cl = f.crop_left;
        last_ct = f.crop_top;
        last_cr = f.crop_right;
        last_cb = f.crop_bottom;
        {
            std::lock_guard clk(cb_mu);
            if (!queue.empty() && queue.front().pb == f.pb) {
                CVPixelBufferRelease(queue.front().pb);
                queue.erase(queue.begin());
            }
            e.ready_frames = count_ready_locked();
        }
        e.status = ::hevc::Ok;
    }
};

// ---- Parent-side Worker Client (inside forked AnyNT guest kernel process) ----

std::mutex g_client_mu;
int g_worker_sock = -1;
pid_t g_worker_pid = -1;
uint8_t* g_worker_shm = nullptr;

static void teardown_worker_locked() {
    if (g_worker_sock >= 0) {
        ::close(g_worker_sock);
        g_worker_sock = -1;
    }
    if (g_worker_pid > 0) {
        int st_w = 0;
        waitpid(g_worker_pid, &st_w, WNOHANG);
        g_worker_pid = -1;
    }
    if (g_worker_shm) {
        ::munmap(g_worker_shm, kHevcShmSize);
        g_worker_shm = nullptr;
    }
}

static bool ensure_worker_locked() {
    if (g_worker_sock >= 0 && g_worker_shm) return true;
    teardown_worker_locked();

    int sv[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return false;
    int one = 1;
    setsockopt(sv[0], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
    setsockopt(sv[1], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
    fcntl(sv[0], F_SETFD, FD_CLOEXEC);
    fcntl(sv[1], F_SETFD, 0);

    int shm_fd = memfd_create_compat("anynt-hevc", false);
    if (shm_fd < 0 || ::ftruncate(shm_fd, static_cast<off_t>(kHevcShmSize)) != 0) {
        if (shm_fd >= 0) ::close(shm_fd);
        ::close(sv[0]);
        ::close(sv[1]);
        return false;
    }
    fcntl(shm_fd, F_SETFD, 0);

    void* map = ::mmap(nullptr, kHevcShmSize, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (map == MAP_FAILED) {
        ::close(shm_fd);
        ::close(sv[0]);
        ::close(sv[1]);
        return false;
    }

    std::string self = self_exe_path();
    std::string s_sock = std::to_string(sv[1]);
    std::string s_shm = std::to_string(shm_fd);
    char* argv[] = {
        const_cast<char*>(self.c_str()),
        const_cast<char*>("--hevc-worker"),
        const_cast<char*>(s_sock.c_str()),
        const_cast<char*>(s_shm.c_str()),
        nullptr,
    };

    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addinherit_np(&fa, sv[1]);
    posix_spawn_file_actions_addinherit_np(&fa, shm_fd);
    posix_spawn_file_actions_addinherit_np(&fa, STDERR_FILENO);

    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT);

    pid_t pid = -1;
    int rc = ::posix_spawn(&pid, self.c_str(), &fa, &attr, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&attr);

    ::close(sv[1]);
    ::close(shm_fd);

    if (rc != 0 || pid <= 0) {
        PN_INFO("[hevc] posix_spawn(--hevc-worker) failed: rc=%d", rc);
        ::munmap(map, kHevcShmSize);
        ::close(sv[0]);
        return false;
    }
    g_worker_sock = sv[0];
    g_worker_pid = pid;
    g_worker_shm = static_cast<uint8_t*>(map);
    PN_INFO("[hevc] started VideoToolbox worker pid=%d", int(pid));
    return true;
}

}  // namespace

int hevc_worker_main(int argc, char** argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc < 4) return 2;
    int sock_fd = std::atoi(argv[2]);
    int shm_fd = std::atoi(argv[3]);
    if (sock_fd < 0 || shm_fd < 0) return 2;

    int one = 1;
    setsockopt(sock_fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
    void* map = ::mmap(nullptr, kHevcShmSize, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    ::close(shm_fd);
    if (map == MAP_FAILED) return 3;
    auto* shm = static_cast<uint8_t*>(map);

    std::unordered_map<uint32_t, std::unique_ptr<Session>> sessions;
    uint32_t next_handle = 1;

    ::hevc::Escape e{};
    while (recv_all(sock_fd, &e, sizeof e)) {
        if (e.version != ::hevc::Escape::kVersion) {
            e.status = ::hevc::InvalidParam;
        } else {
            switch (e.op) {
            case ::hevc::Probe:
                e.flags = ::hevc::kCapAvailable | ::hevc::kCapMain10;
                e.status = ::hevc::Ok;
                break;
            case ::hevc::Create: {
                uint32_t h = next_handle++;
                if (h == 0) h = next_handle++;
                sessions[h] = std::make_unique<Session>();
                e.handle = h;
                e.status = ::hevc::Ok;
                break;
            }
            case ::hevc::Destroy: {
                auto it = sessions.find(e.handle);
                if (it == sessions.end()) {
                    e.status = ::hevc::InvalidHandle;
                } else {
                    sessions.erase(it);
                    e.status = ::hevc::Ok;
                }
                break;
            }
            case ::hevc::Flush: {
                auto it = sessions.find(e.handle);
                if (it == sessions.end()) e.status = ::hevc::InvalidHandle;
                else it->second->do_flush(e);
                break;
            }
            case ::hevc::Drain: {
                auto it = sessions.find(e.handle);
                if (it == sessions.end()) e.status = ::hevc::InvalidHandle;
                else it->second->do_drain(e);
                break;
            }
            case ::hevc::Configure: {
                auto it = sessions.find(e.handle);
                if (it == sessions.end()) e.status = ::hevc::InvalidHandle;
                else it->second->do_configure(e, shm, kHevcShmSize);
                break;
            }
            case ::hevc::Decode: {
                auto it = sessions.find(e.handle);
                if (it == sessions.end()) e.status = ::hevc::InvalidHandle;
                else it->second->do_decode(e, shm, kHevcShmSize);
                break;
            }
            case ::hevc::PopFrame: {
                auto it = sessions.find(e.handle);
                if (it == sessions.end()) e.status = ::hevc::InvalidHandle;
                else it->second->do_pop_frame(e, shm, kHevcShmSize);
                break;
            }
            default:
                e.status = ::hevc::InvalidParam;
                break;
            }
        }
        if (!send_all(sock_fd, &e, sizeof e)) break;
    }

    sessions.clear();
    ::munmap(map, kHevcShmSize);
    ::close(sock_fd);
    return 0;
}

NTSTATUS hevc_escape(::hevc::Escape& e) {
    if (e.version != ::hevc::Escape::kVersion) {
        e.status = ::hevc::InvalidParam;
        return st::SUCCESS;
    }
    if (e.op == ::hevc::Probe) {
        e.flags = ::hevc::kCapAvailable | ::hevc::kCapMain10;
        e.status = ::hevc::Ok;
        return st::SUCCESS;
    }

    std::lock_guard lk(g_client_mu);
    if (!ensure_worker_locked()) {
        e.status = ::hevc::Unsupported;
        return st::SUCCESS;
    }

    if (e.op == ::hevc::Configure || e.op == ::hevc::Decode) {
        if (!e.in_ptr || e.in_size == 0 || e.in_size > kHevcShmSize) {
            e.status = ::hevc::InvalidParam;
            return st::SUCCESS;
        }
        if (!vm_copy_from_guest(g_worker_shm, e.in_ptr, e.in_size)) {
            e.status = ::hevc::InvalidParam;
            return st::SUCCESS;
        }
    }

    const uint64_t saved_out_ptr = e.out_ptr;
    const uint32_t saved_out_cap = e.out_capacity;
    if (!send_all(g_worker_sock, &e, sizeof e) || !recv_all(g_worker_sock, &e, sizeof e)) {
        PN_INFO("[hevc] VideoToolbox worker IPC lost");
        teardown_worker_locked();
        e.status = ::hevc::DecodeError;
        return st::SUCCESS;
    }

    if (e.op == ::hevc::PopFrame && e.status == ::hevc::Ok && e.has_frame &&
        saved_out_ptr != 0 && saved_out_cap > 0 && e.out_size > 0 && e.out_size <= saved_out_cap &&
        e.out_size <= kHevcShmSize) {
        if (!vm_copy_to_guest(saved_out_ptr, g_worker_shm, e.out_size)) {
            e.status = ::hevc::InvalidParam;
        }
    }
    return st::SUCCESS;
}

}  // namespace pn::win32k

#endif  // defined(__APPLE__)
