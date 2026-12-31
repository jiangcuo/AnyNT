// hevcdecoder.dll: Windows Media Foundation H.265/HEVC decoder MFT (CLSID_CMSH265DecoderMFT)
// bridging to the host hardware HEVC decoder (Apple Silicon VideoToolbox on macOS) via
// gdi32!D3DKMTEscape (driver/common/hevc_proto.hpp).
//
// Microsoft Edge loads C:\Windows\System32\hevcdecoder.dll automatically during GPU pre-sandbox
// warmup and instantiates CLSID_CMSH265DecoderMFT via DllGetClassObject -> IClassFactory ->
// IMFTransform, delivering 8-bit Main (NV12) and 10-bit Main10 (P010) D3D11 textures directly
// to DXVAVideoDecodeAccelerator (and software IMFMediaBuffer frames when D3D11 is not set).
#define INITGUID
#include <windows.h>

#include <d3d11.h>
#include <dxgi.h>
#include <mfapi.h>
#include <mferror.h>
#include <mfidl.h>
#include <mftransform.h>
#include <objbase.h>

#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "../common/hevc_proto.hpp"

extern "C" __declspec(dllimport) LONG WINAPI NtDisplayString(void*);

namespace {

std::atomic<LONG> g_objects{0};

void say(const char* fmt, ...) {
    char s[320];
    va_list a;
    va_start(a, fmt);
    vsnprintf(s, sizeof s, fmt, a);
    va_end(a);
    WCHAR w[320];
    int n = 0;
    for (; s[n] && n < 319; ++n) w[n] = WCHAR(static_cast<unsigned char>(s[n]));
    w[n] = 0;
    struct {
        USHORT len, max_len;
        WCHAR* buf;
    } u = {USHORT(n * 2), USHORT(n * 2), w};
    NtDisplayString(&u);
}

// ---- Local GUID definitions (zero -lmfuuid dependency across zig/MinGW toolchains) ----------

constexpr GUID make_guid(uint32_t d1, uint16_t d2, uint16_t d3,
                         uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3,
                         uint8_t b4, uint8_t b5, uint8_t b6, uint8_t b7) {
    return {d1, d2, d3, {b0, b1, b2, b3, b4, b5, b6, b7}};
}

// {420A51A3-D605-430C-B4FC-45274FA6C562}
constexpr GUID kCLSID_CMSH265DecoderMFT = make_guid(
    0x420A51A3, 0xD605, 0x430C, 0xB4, 0xFC, 0x45, 0x27, 0x4F, 0xA6, 0xC5, 0x62);

// {BF94C121-5B05-4E6F-8000-BA598961414D}
constexpr GUID kIID_IMFTransform = make_guid(
    0xBF94C121, 0x5B05, 0x4E6F, 0x80, 0x00, 0xBA, 0x59, 0x89, 0x61, 0x41, 0x4D);

// {EB533D5D-2DB6-40F8-97A9-494692014F07}
constexpr GUID kIID_IMFDXGIDeviceManager = make_guid(
    0xEB533D5D, 0x2DB6, 0x40F8, 0x97, 0xA9, 0x49, 0x46, 0x92, 0x01, 0x4F, 0x07);

// {DB6F6DDB-AC77-4E88-8253-819DF9BBF140}
constexpr GUID kIID_ID3D11Device = make_guid(
    0xDB6F6DDB, 0xAC77, 0x4E88, 0x82, 0x53, 0x81, 0x9D, 0xF9, 0xBB, 0xF1, 0x40);

// {6F15AAF2-D208-4E89-9AB4-489535D34F9C}
constexpr GUID kIID_ID3D11Texture2D = make_guid(
    0x6F15AAF2, 0xD208, 0x4E89, 0x9A, 0xB4, 0x48, 0x95, 0x35, 0xD3, 0x4F, 0x9C);

// Media types & subtypes
constexpr GUID kMFMediaType_Video = make_guid(
    0x73646976, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
constexpr GUID kMFVideoFormat_HEVC = make_guid(
    0x43564548, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
constexpr GUID kMFVideoFormat_HEVC_ES = make_guid(
    0x53564548, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
constexpr GUID kMFVideoFormat_NV12 = make_guid(
    0x3231564E, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
constexpr GUID kMFVideoFormat_P010 = make_guid(
    0x30313050, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);

// Media type attributes
constexpr GUID kMF_MT_MAJOR_TYPE = make_guid(
    0x48EBA18E, 0xF8C9, 0x4687, 0xBF, 0x11, 0x0A, 0x74, 0xC9, 0xF9, 0x6A, 0x8F);
constexpr GUID kMF_MT_SUBTYPE = make_guid(
    0xF7E34C9A, 0x42E8, 0x4714, 0xB7, 0x4B, 0xCB, 0x29, 0xD7, 0x2C, 0x35, 0xE5);
constexpr GUID kMF_MT_FRAME_SIZE = make_guid(
    0x1652C33D, 0xD6B2, 0x4012, 0xB8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xA3, 0x7D);
constexpr GUID kMF_MT_FRAME_RATE = make_guid(
    0xC459A2E8, 0x3D2C, 0x4E44, 0xB1, 0x32, 0xFE, 0xE5, 0x15, 0x6C, 0x7B, 0xB0);
constexpr GUID kMF_MT_PIXEL_ASPECT_RATIO = make_guid(
    0xC6376A1E, 0x8D0A, 0x4027, 0xBE, 0x45, 0x6D, 0x9A, 0x0A, 0xD3, 0x9B, 0xB6);
constexpr GUID kMF_MT_INTERLACE_MODE = make_guid(
    0xE2724BB8, 0xE676, 0x4806, 0xB4, 0xB2, 0xA8, 0xD6, 0xEF, 0xB4, 0x4C, 0xCD);
constexpr GUID kMF_MT_ALL_SAMPLES_INDEPENDENT = make_guid(
    0xC9173739, 0x5E56, 0x461C, 0xB7, 0x13, 0x46, 0xFB, 0x99, 0x5C, 0xB9, 0x5F);
constexpr GUID kMF_MT_DEFAULT_STRIDE = make_guid(
    0x644B4E48, 0x1E02, 0x4516, 0xB0, 0xEB, 0xC0, 0x1C, 0xA9, 0xD4, 0x9A, 0xC6);
constexpr GUID kMF_MT_SAMPLE_SIZE = make_guid(
    0xDAD3AB78, 0x1990, 0x408B, 0xBC, 0xE2, 0xEB, 0xA6, 0x73, 0xDA, 0xCC, 0x10);
constexpr GUID kMF_MT_FIXED_SIZE_SAMPLES = make_guid(
    0xB8EBEFAF, 0xB718, 0x4E04, 0xB0, 0xA9, 0x11, 0x67, 0x75, 0xE3, 0x32, 0x1B);
constexpr GUID kMF_MT_GEOMETRIC_APERTURE = make_guid(
    0x66758743, 0x7E5F, 0x400D, 0x98, 0x0A, 0xAA, 0x85, 0x96, 0xC8, 0x56, 0x96);
constexpr GUID kMF_MT_MINIMUM_DISPLAY_APERTURE = make_guid(
    0x773C9AC0, 0x3274, 0x4F29, 0xB7, 0x21, 0xC8, 0x19, 0x31, 0xE5, 0x7B, 0x96);
constexpr GUID kMF_MT_MPEG_SEQUENCE_HEADER = make_guid(
    0x9AA7E155, 0xB64A, 0x4C1D, 0xA5, 0x00, 0x45, 0x5D, 0x60, 0x0B, 0x65, 0x60);
constexpr GUID kMF_MT_VIDEO_PRIMARIES = make_guid(
    0xDBFBE4D7, 0x0740, 0x4EE0, 0x81, 0x92, 0x85, 0x0A, 0xB0, 0xE2, 0x19, 0x35);
constexpr GUID kMF_MT_TRANSFER_FUNCTION = make_guid(
    0x5FB0FCE9, 0xBE5C, 0x4935, 0xA8, 0x11, 0xEC, 0x83, 0x8F, 0x8E, 0xED, 0x93);
constexpr GUID kMF_MT_YUV_MATRIX = make_guid(
    0x3E23D450, 0x2C75, 0x4D25, 0xA0, 0x0E, 0xB9, 0x16, 0x70, 0xD1, 0x23, 0x27);
constexpr GUID kMF_MT_VIDEO_NOMINAL_RANGE = make_guid(
    0xC21B8EE5, 0xB956, 0x4071, 0x8D, 0xAF, 0x32, 0x5E, 0xDF, 0x5C, 0xAB, 0x11);

// MFT / D3D11 DXVA attributes checked by Edge DXVAVideoDecodeAccelerator
constexpr GUID kMF_SA_D3D_AWARE = make_guid(
    0xEAA35C29, 0x775E, 0x488E, 0x9B, 0x61, 0xB3, 0x28, 0x3E, 0x49, 0x58, 0x3B);
constexpr GUID kMF_SA_D3D11_AWARE = make_guid(
    0x206B4FC8, 0xFCF9, 0x4C51, 0xAF, 0xE3, 0x97, 0x64, 0x36, 0x9E, 0x33, 0xA0);
constexpr GUID kMF_SA_D3D11_BINDFLAGS = make_guid(
    0xEACF97AD, 0x065C, 0x4408, 0xBE, 0xE3, 0xFD, 0xCB, 0xFD, 0x12, 0x8B, 0xE2);
constexpr GUID kMF_SA_D3D11_USAGE = make_guid(
    0xE85FE442, 0x2CA3, 0x486E, 0xA9, 0xC7, 0x10, 0x9D, 0xDA, 0x60, 0x98, 0x80);
constexpr GUID kMF_SA_D3D11_SHARED = make_guid(
    0x7B8F32C3, 0x6D96, 0x4B89, 0x92, 0x03, 0xDD, 0x38, 0xB6, 0x14, 0x14, 0xF3);
constexpr GUID kMF_SA_D3D11_SHARED_WITHOUT_MUTEX = make_guid(
    0x39DBD44D, 0x2E44, 0x4931, 0xA4, 0xC8, 0x35, 0x2D, 0x3D, 0xC4, 0x21, 0x15);
constexpr GUID kMF_SA_MINIMUM_OUTPUT_SAMPLE_COUNT = make_guid(
    0x851745D5, 0xC3D6, 0x476D, 0x95, 0x27, 0x49, 0x8E, 0xF2, 0xD1, 0x0D, 0x18);
constexpr GUID kMF_SA_MINIMUM_OUTPUT_SAMPLE_COUNT_PROGRESSIVE = make_guid(
    0x0F5523A5, 0x1CB2, 0x47C5, 0xA5, 0x50, 0x2E, 0xEB, 0x84, 0xB4, 0xD1, 0x4A);
constexpr GUID kMFT_SUPPORT_DYNAMIC_FORMAT_CHANGE = make_guid(
    0x5316F04F, 0x435D, 0x4D62, 0xA7, 0xC3, 0x2D, 0x10, 0xAD, 0xAA, 0x8E, 0xC0);
constexpr GUID kMFSampleExtension_CleanPoint = make_guid(
    0x9CDF01D8, 0xA0F0, 0x43BA, 0xB0, 0x77, 0xEA, 0xA0, 0x6C, 0xBD, 0x72, 0x8A);

constexpr uint32_t kMaxQueuedFrames = 8;
constexpr size_t kMaxTexturePool = 24;

// ---- Host Escape Transport (gdi32!D3DKMTEscape) ---------------------------------------------

struct KmtEscape {
    UINT adapter, device, type, flags;
    void* data;
    UINT size, context;
};

using PfnD3DKMTEscape = LONG(WINAPI*)(const KmtEscape*);
PfnD3DKMTEscape g_d3dkmt_escape = nullptr;

bool call_escape(hevc::Escape& esc) {
    if (!g_d3dkmt_escape) {
        HMODULE gdi = GetModuleHandleW(L"gdi32.dll");
        if (!gdi) gdi = LoadLibraryW(L"gdi32.dll");
        if (!gdi) return false;
        g_d3dkmt_escape = reinterpret_cast<PfnD3DKMTEscape>(
            reinterpret_cast<void*>(GetProcAddress(gdi, "D3DKMTEscape")));
        if (!g_d3dkmt_escape) return false;
    }
    esc.magic = hevc::Escape::kMagic;
    esc.version = hevc::Escape::kVersion;
    KmtEscape k{hevc::kAdapter, 0, 0, 0, &esc, sizeof esc, 0};
    return g_d3dkmt_escape(&k) >= 0;
}

uint64_t pack_u32_pair(uint32_t hi, uint32_t lo) {
    return (static_cast<uint64_t>(hi) << 32) | static_cast<uint64_t>(lo);
}

void unpack_u32_pair(uint64_t v, uint32_t& hi, uint32_t& lo) {
    hi = static_cast<uint32_t>(v >> 32);
    lo = static_cast<uint32_t>(v & 0xFFFFFFFFu);
}

uint32_t map_iso_primaries_to_mf(uint32_t p) {
    switch (p) {
        case 1: return 2;  // MFVideoPrimaries_BT709
        case 4: return 3;  // MFVideoPrimaries_BT470_2_SysM
        case 5: return 4;  // MFVideoPrimaries_BT470_2_SysBG
        case 6: return 5;  // MFVideoPrimaries_SMPTE170M
        case 7: return 6;  // MFVideoPrimaries_SMPTE240M
        case 9: return 9;  // MFVideoPrimaries_BT2020
        default: return 0;
    }
}

uint32_t map_iso_transfer_to_mf(uint32_t t) {
    switch (t) {
        case 1:
        case 6:
        case 14:
        case 15: return 5;   // MFVideoTransFunc_709
        case 4: return 4;    // MFVideoTransFunc_22
        case 5: return 10;   // MFVideoTransFunc_28
        case 7: return 6;    // MFVideoTransFunc_240M
        case 8: return 1;    // MFVideoTransFunc_10
        case 13: return 11;  // MFVideoTransFunc_sRGB
        case 16: return 15;  // MFVideoTransFunc_2084 (HDR10 PQ)
        case 18: return 16;  // MFVideoTransFunc_HLG
        default: return 0;
    }
}

uint32_t map_iso_matrix_to_mf(uint32_t m) {
    switch (m) {
        case 1: return 1;  // MFVideoTransferMatrix_BT709
        case 5:
        case 6: return 2;  // MFVideoTransferMatrix_BT601
        case 7: return 3;  // MFVideoTransferMatrix_SMPTE240M
        case 9:
        case 10: return 4;  // MFVideoTransferMatrix_BT2020_10
        default: return 0;
    }
}

struct ScopedSrwLock {
    SRWLOCK& lk;
    explicit ScopedSrwLock(SRWLOCK& l) : lk(l) { AcquireSRWLockExclusive(&lk); }
    ~ScopedSrwLock() { ReleaseSRWLockExclusive(&lk); }
};

// ---- HevcDecoderMft (IMFTransform) ----------------------------------------------------------

class HevcDecoderMft final : public IMFTransform {
public:
    HevcDecoderMft() { ++g_objects; }

    ~HevcDecoderMft() {
        release_d3d_resources();
        if (handle_) {
            hevc::Escape esc{};
            esc.op = hevc::Op::Destroy;
            esc.handle = handle_;
            call_escape(esc);
            handle_ = 0;
        }
        if (input_type_) input_type_->Release();
        if (output_type_) output_type_->Release();
        if (out_attrs_) out_attrs_->Release();
        if (attrs_) attrs_->Release();
        if (IUnknown* m = marshal_.load()) m->Release();
        --g_objects;
    }

    HRESULT init() {
        hevc::Escape probe{};
        probe.op = hevc::Op::Probe;
        if (!call_escape(probe) || probe.status != hevc::Status::Ok ||
            (probe.flags & hevc::kCapAvailable) == 0) {
            say("[hevcdecoder] host HEVC decoder unavailable (status=%u flags=0x%x)",
                probe.status, probe.flags);
            return E_FAIL;
        }
        host_caps_ = probe.flags;

        hevc::Escape create{};
        create.op = hevc::Op::Create;
        if (!call_escape(create) || create.status != hevc::Status::Ok || !create.handle) {
            say("[hevcdecoder] Create failed (status=%u)", create.status);
            return E_FAIL;
        }
        handle_ = create.handle;

        HRESULT hr = MFCreateAttributes(&attrs_, 8);
        if (FAILED(hr)) return hr;
        attrs_->SetUINT32(kMF_SA_D3D_AWARE, 1);
        attrs_->SetUINT32(kMF_SA_D3D11_AWARE, 1);
        attrs_->SetUINT32(kMFT_SUPPORT_DYNAMIC_FORMAT_CHANGE, 1);
        attrs_->SetUINT32(kMF_SA_MINIMUM_OUTPUT_SAMPLE_COUNT, 8);
        attrs_->SetUINT32(kMF_SA_MINIMUM_OUTPUT_SAMPLE_COUNT_PROGRESSIVE, 8);

        hr = MFCreateAttributes(&out_attrs_, 8);
        if (FAILED(hr)) return hr;
        out_attrs_->SetUINT32(kMF_SA_D3D11_BINDFLAGS,
                              D3D11_BIND_DECODER | D3D11_BIND_SHADER_RESOURCE);
        out_attrs_->SetUINT32(kMF_SA_D3D11_USAGE, D3D11_USAGE_DEFAULT);
        out_attrs_->SetUINT32(kMF_SA_D3D11_SHARED, 0);
        out_attrs_->SetUINT32(kMF_SA_D3D11_SHARED_WITHOUT_MUTEX, 0);

        say("[hevcdecoder] created session handle=%u caps=0x%x", handle_, host_caps_);
        return S_OK;
    }

    // ---- IUnknown ----
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG n = --refs_;
        if (!n) delete this;
        return n;
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, kIID_IMFTransform)) {
            *ppv = static_cast<IMFTransform*>(this);
            AddRef();
            return S_OK;
        }
        if (IsEqualIID(riid, IID_IMarshal)) {
            IUnknown* m = marshal_.load(std::memory_order_acquire);
            if (!m) {
                IUnknown* fresh = nullptr;
                HRESULT hr = CoCreateFreeThreadedMarshaler(static_cast<IMFTransform*>(this), &fresh);
                if (FAILED(hr)) return hr;
                IUnknown* expected = nullptr;
                if (!marshal_.compare_exchange_strong(expected, fresh)) {
                    fresh->Release();
                    m = expected;
                } else {
                    m = fresh;
                }
            }
            return m->QueryInterface(riid, ppv);
        }
        return E_NOINTERFACE;
    }

    // ---- IMFTransform: stream metadata ----
    HRESULT STDMETHODCALLTYPE GetStreamLimits(DWORD* in_min, DWORD* in_max,
                                              DWORD* out_min, DWORD* out_max) override {
        if (!in_min || !in_max || !out_min || !out_max) return E_POINTER;
        *in_min = *in_max = 1;
        *out_min = *out_max = 1;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetStreamCount(DWORD* in_count, DWORD* out_count) override {
        if (!in_count || !out_count) return E_POINTER;
        *in_count = 1;
        *out_count = 1;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetStreamIDs(DWORD, DWORD*, DWORD, DWORD*) override {
        return E_NOTIMPL;  // Standard MF: single input/output stream with ID 0.
    }

    HRESULT STDMETHODCALLTYPE GetInputStreamInfo(DWORD stream_id,
                                                 MFT_INPUT_STREAM_INFO* info) override {
        if (stream_id != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (!info) return E_POINTER;
        memset(info, 0, sizeof *info);
        info->dwFlags = MFT_INPUT_STREAM_WHOLE_SAMPLES | MFT_INPUT_STREAM_SINGLE_SAMPLE_PER_BUFFER;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetOutputStreamInfo(DWORD stream_id,
                                                  MFT_OUTPUT_STREAM_INFO* info) override {
        if (stream_id != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (!info) return E_POINTER;
        ScopedSrwLock guard(lock_);
        memset(info, 0, sizeof *info);
        uint32_t w = (cur_w_ + 1u) & ~1u;
        uint32_t h = (cur_h_ + 1u) & ~1u;
        uint32_t bpc = (cur_bit_depth_ == 10 || out_is_p010_) ? 2u : 1u;
        info->cbSize = w * bpc * (h + h / 2u);
        info->cbAlignment = 0;
        info->dwFlags = MFT_OUTPUT_STREAM_WHOLE_SAMPLES |
                        MFT_OUTPUT_STREAM_SINGLE_SAMPLE_PER_BUFFER |
                        MFT_OUTPUT_STREAM_FIXED_SAMPLE_SIZE |
                        MFT_OUTPUT_STREAM_PROVIDES_SAMPLES;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetAttributes(IMFAttributes** pp_attrs) override {
        if (!pp_attrs) return E_POINTER;
        if (!attrs_) return E_UNEXPECTED;
        attrs_->AddRef();
        *pp_attrs = attrs_;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetInputStreamAttributes(DWORD stream_id,
                                                       IMFAttributes** pp_attrs) override {
        if (stream_id != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (!pp_attrs) return E_POINTER;
        return E_NOTIMPL;
    }

    HRESULT STDMETHODCALLTYPE GetOutputStreamAttributes(DWORD stream_id,
                                                        IMFAttributes** pp_attrs) override {
        if (stream_id != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (!pp_attrs) return E_POINTER;
        if (!out_attrs_) return E_UNEXPECTED;
        out_attrs_->AddRef();
        *pp_attrs = out_attrs_;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE DeleteInputStream(DWORD) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE AddInputStreams(DWORD, DWORD*) override { return E_NOTIMPL; }

    // ---- IMFTransform: media type negotiation ----
    HRESULT STDMETHODCALLTYPE GetInputAvailableType(DWORD stream_id, DWORD idx,
                                                    IMFMediaType** pp_type) override {
        if (stream_id != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (!pp_type) return E_POINTER;
        *pp_type = nullptr;
        if (idx > 1) return MF_E_NO_MORE_TYPES;
        IMFMediaType* mt = nullptr;
        HRESULT hr = MFCreateMediaType(&mt);
        if (FAILED(hr)) return hr;
        mt->SetGUID(kMF_MT_MAJOR_TYPE, kMFMediaType_Video);
        mt->SetGUID(kMF_MT_SUBTYPE, idx == 0 ? kMFVideoFormat_HEVC : kMFVideoFormat_HEVC_ES);
        *pp_type = mt;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetOutputAvailableType(DWORD stream_id, DWORD idx,
                                                     IMFMediaType** pp_type) override {
        if (stream_id != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (!pp_type) return E_POINTER;
        *pp_type = nullptr;
        ScopedSrwLock guard(lock_);
        if (!input_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;

        bool offer_p010 = false;
        if (format_known_) {
            if (idx > 0) return MF_E_NO_MORE_TYPES;
            offer_p010 = (cur_bit_depth_ == 10);
        } else {
            const bool can_main10 = (host_caps_ & hevc::kCapMain10) != 0;
            if (idx == 0) offer_p010 = false;
            else if (idx == 1 && can_main10) offer_p010 = true;
            else return MF_E_NO_MORE_TYPES;
        }
        return build_output_media_type(offer_p010, pp_type);
    }

    HRESULT STDMETHODCALLTYPE SetInputType(DWORD stream_id, IMFMediaType* p_type,
                                           DWORD flags) override {
        if (stream_id != 0) return MF_E_INVALIDSTREAMNUMBER;
        ScopedSrwLock guard(lock_);
        if (!p_type) {
            if (!(flags & MFT_SET_TYPE_TEST_ONLY)) {
                if (input_type_) {
                    input_type_->Release();
                    input_type_ = nullptr;
                }
            }
            return S_OK;
        }

        GUID major{}, sub{};
        if (FAILED(p_type->GetGUID(kMF_MT_MAJOR_TYPE, &major)) ||
            !IsEqualGUID(major, kMFMediaType_Video))
            return MF_E_INVALIDMEDIATYPE;
        if (FAILED(p_type->GetGUID(kMF_MT_SUBTYPE, &sub)) ||
            (!IsEqualGUID(sub, kMFVideoFormat_HEVC) && !IsEqualGUID(sub, kMFVideoFormat_HEVC_ES)))
            return MF_E_INVALIDMEDIATYPE;

        if (flags & MFT_SET_TYPE_TEST_ONLY) return S_OK;

        IMFMediaType* clone = nullptr;
        HRESULT hr = MFCreateMediaType(&clone);
        if (FAILED(hr)) return hr;
        p_type->CopyAllItems(clone);
        if (input_type_) input_type_->Release();
        input_type_ = clone;

        UINT64 sz = 0;
        if (SUCCEEDED(p_type->GetUINT64(kMF_MT_FRAME_SIZE, &sz))) {
            uint32_t w = 0, h = 0;
            unpack_u32_pair(sz, w, h);
            if (w >= 16 && h >= 16) {
                cur_w_ = w;
                cur_h_ = h;
                crop_left_ = 0;
                crop_top_ = 0;
                crop_right_ = w;
                crop_bottom_ = h;
            }
        }
        UINT64 fr = 0;
        if (SUCCEEDED(p_type->GetUINT64(kMF_MT_FRAME_RATE, &fr)) && fr != 0)
            unpack_u32_pair(fr, fps_num_, fps_den_);
        UINT64 par = 0;
        if (SUCCEEDED(p_type->GetUINT64(kMF_MT_PIXEL_ASPECT_RATIO, &par)) && par != 0)
            unpack_u32_pair(par, par_num_, par_den_);

        // Optional hvcC / Annex-B parameter sets carried on the input media type
        UINT32 hdr_len = 0;
        if (SUCCEEDED(p_type->GetBlobSize(kMF_MT_MPEG_SEQUENCE_HEADER, &hdr_len)) && hdr_len > 0) {
            std::vector<uint8_t> blob(hdr_len);
            if (SUCCEEDED(p_type->GetBlob(kMF_MT_MPEG_SEQUENCE_HEADER, blob.data(), hdr_len, nullptr))) {
                hevc::Escape cfg{};
                cfg.op = hevc::Op::Configure;
                cfg.handle = handle_;
                cfg.in_ptr = reinterpret_cast<uint64_t>(blob.data());
                cfg.in_size = hdr_len;
                if (call_escape(cfg) && cfg.status == hevc::Status::Ok && cfg.width && cfg.height) {
                    apply_format_metadata(cfg);
                }
            }
        }
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE SetOutputType(DWORD stream_id, IMFMediaType* p_type,
                                            DWORD flags) override {
        if (stream_id != 0) return MF_E_INVALIDSTREAMNUMBER;
        ScopedSrwLock guard(lock_);
        if (!p_type) {
            if (!(flags & MFT_SET_TYPE_TEST_ONLY)) {
                if (output_type_) {
                    output_type_->Release();
                    output_type_ = nullptr;
                }
            }
            return S_OK;
        }
        if (!input_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;

        GUID major{}, sub{};
        if (FAILED(p_type->GetGUID(kMF_MT_MAJOR_TYPE, &major)) ||
            !IsEqualGUID(major, kMFMediaType_Video))
            return MF_E_INVALIDMEDIATYPE;
        if (FAILED(p_type->GetGUID(kMF_MT_SUBTYPE, &sub)))
            return MF_E_INVALIDMEDIATYPE;

        const bool is_nv12 = IsEqualGUID(sub, kMFVideoFormat_NV12);
        const bool is_p010 = IsEqualGUID(sub, kMFVideoFormat_P010);
        if (!is_nv12 && !is_p010) return MF_E_INVALIDMEDIATYPE;
        if (format_known_) {
            if (cur_bit_depth_ == 10 && !is_p010) return MF_E_INVALIDMEDIATYPE;
            if (cur_bit_depth_ != 10 && !is_nv12) return MF_E_INVALIDMEDIATYPE;
        }
        if (flags & MFT_SET_TYPE_TEST_ONLY) return S_OK;

        IMFMediaType* clone = nullptr;
        HRESULT hr = MFCreateMediaType(&clone);
        if (FAILED(hr)) return hr;
        p_type->CopyAllItems(clone);
        if (output_type_) output_type_->Release();
        output_type_ = clone;

        const bool format_changed = (out_is_p010_ != is_p010);
        out_is_p010_ = is_p010;
        stream_change_pending_ = false;
        if (format_changed) clear_texture_pool();
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetInputCurrentType(DWORD stream_id,
                                                  IMFMediaType** pp_type) override {
        if (stream_id != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (!pp_type) return E_POINTER;
        *pp_type = nullptr;
        ScopedSrwLock guard(lock_);
        if (!input_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
        IMFMediaType* clone = nullptr;
        HRESULT hr = MFCreateMediaType(&clone);
        if (FAILED(hr)) return hr;
        input_type_->CopyAllItems(clone);
        *pp_type = clone;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetOutputCurrentType(DWORD stream_id,
                                                   IMFMediaType** pp_type) override {
        if (stream_id != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (!pp_type) return E_POINTER;
        *pp_type = nullptr;
        ScopedSrwLock guard(lock_);
        if (!output_type_) {
            if (!format_known_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            return build_output_media_type(cur_bit_depth_ == 10, pp_type);
        }
        return build_output_media_type(format_known_ ? (cur_bit_depth_ == 10) : out_is_p010_, pp_type);
    }

    // ---- IMFTransform: status & messages ----
    HRESULT STDMETHODCALLTYPE GetInputStatus(DWORD stream_id, DWORD* flags) override {
        if (stream_id != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (!flags) return E_POINTER;
        ScopedSrwLock guard(lock_);
        *flags = (ready_frames_ >= kMaxQueuedFrames || stream_change_pending_)
                     ? 0
                     : MFT_INPUT_STATUS_ACCEPT_DATA;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetOutputStatus(DWORD* flags) override {
        if (!flags) return E_POINTER;
        ScopedSrwLock guard(lock_);
        hevc::Escape peek{};
        peek.op = hevc::Op::PopFrame;
        peek.handle = handle_;
        peek.out_ptr = 0;
        if (call_escape(peek) && peek.status == hevc::Status::Ok && peek.has_frame) {
            ready_frames_ = peek.ready_frames;
            *flags = MFT_OUTPUT_STATUS_SAMPLE_READY;
        } else {
            *flags = 0;
        }
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE SetOutputBounds(LONGLONG, LONGLONG) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE ProcessEvent(DWORD, IMFMediaEvent*) override { return E_NOTIMPL; }

    HRESULT STDMETHODCALLTYPE ProcessMessage(MFT_MESSAGE_TYPE msg, ULONG_PTR param) override {
        ScopedSrwLock guard(lock_);
        switch (msg) {
            case MFT_MESSAGE_SET_D3D_MANAGER:
                return set_d3d_manager(reinterpret_cast<IUnknown*>(param));

            case MFT_MESSAGE_NOTIFY_BEGIN_STREAMING:
            case MFT_MESSAGE_NOTIFY_START_OF_STREAM:
            case MFT_MESSAGE_NOTIFY_END_OF_STREAM:
            case MFT_MESSAGE_NOTIFY_END_STREAMING:
                return S_OK;

            case MFT_MESSAGE_COMMAND_FLUSH: {
                hevc::Escape esc{};
                esc.op = hevc::Op::Flush;
                esc.handle = handle_;
                call_escape(esc);
                ready_frames_ = 0;
                stream_change_pending_ = false;
                return S_OK;
            }

            case MFT_MESSAGE_COMMAND_DRAIN: {
                hevc::Escape esc{};
                esc.op = hevc::Op::Drain;
                esc.handle = handle_;
                if (call_escape(esc) && esc.status == hevc::Status::Ok) {
                    ready_frames_ = esc.ready_frames;
                }
                return S_OK;
            }

            default:
                return S_OK;
        }
    }

    // ---- IMFTransform: decode data path ----
    HRESULT STDMETHODCALLTYPE ProcessInput(DWORD stream_id, IMFSample* p_sample,
                                           DWORD flags) override {
        if (stream_id != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (!p_sample) return E_POINTER;
        if (flags != 0) return E_INVALIDARG;

        ScopedSrwLock guard(lock_);
        if (!input_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
        if (stream_change_pending_ || ready_frames_ >= kMaxQueuedFrames)
            return MF_E_NOTACCEPTING;

        IMFMediaBuffer* buf = nullptr;
        HRESULT hr = p_sample->ConvertToContiguousBuffer(&buf);
        if (FAILED(hr) || !buf) return FAILED(hr) ? hr : E_FAIL;

        BYTE* data = nullptr;
        DWORD max_len = 0, cur_len = 0;
        hr = buf->Lock(&data, &max_len, &cur_len);
        if (FAILED(hr)) {
            buf->Release();
            return hr;
        }

        LONGLONG sample_time = 0, sample_dur = 0;
        p_sample->GetSampleTime(&sample_time);
        p_sample->GetSampleDuration(&sample_dur);

        hevc::Escape dec{};
        dec.op = hevc::Op::Decode;
        dec.handle = handle_;
        dec.in_ptr = reinterpret_cast<uint64_t>(data);
        dec.in_size = cur_len;
        dec.pts = sample_time;
        dec.duration = sample_dur;

        bool ok = call_escape(dec);
        buf->Unlock();
        buf->Release();

        if (!ok) return E_FAIL;
        if (dec.status == hevc::Status::DecodeError || dec.status == hevc::Status::InvalidHandle) {
            say("[hevcdecoder] Decode failed status=%u in_size=%u", dec.status, cur_len);
            return E_FAIL;
        }

        ready_frames_ = dec.ready_frames;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE ProcessOutput(DWORD flags, DWORD count,
                                            MFT_OUTPUT_DATA_BUFFER* samples,
                                            DWORD* status) override {
        if (flags != 0 || count != 1) return E_INVALIDARG;
        if (!samples || !status) return E_POINTER;
        *status = 0;
        samples[0].dwStatus = 0;
        samples[0].pEvents = nullptr;

        ScopedSrwLock guard(lock_);
        if (!input_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;

        // 1. Peek next display-ordered frame WITHOUT popping so format changes are lossless.
        hevc::Escape peek{};
        peek.op = hevc::Op::PopFrame;
        peek.handle = handle_;
        peek.out_ptr = 0;
        if (!call_escape(peek) || peek.status != hevc::Status::Ok) return E_FAIL;
        ready_frames_ = peek.ready_frames;
        if (!peek.has_frame) return MF_E_TRANSFORM_NEED_MORE_INPUT;

        // 2. Check if this is the initial frame or if coded size / crop / bit-depth / color changed.
        // Normalize peeked metadata identically to apply_format_metadata() so re-peeking the
        // same unpopped frame after SetOutputType() never re-triggers STREAM_CHANGE.
        const uint32_t pw = peek.width;
        const uint32_t ph = peek.height;
        const uint32_t pcl = peek.crop_left;
        const uint32_t pct = peek.crop_top;
        const uint32_t pcr = (peek.crop_right > pcl && peek.crop_right <= pw) ? peek.crop_right : pw;
        const uint32_t pcb = (peek.crop_bottom > pct && peek.crop_bottom <= ph) ? peek.crop_bottom : ph;
        const uint32_t pbd = (peek.bit_depth == 10) ? 10u : 8u;

        const bool fmt_diff =
            !announced_format_ ||
            pw != cur_w_ ||
            ph != cur_h_ ||
            pbd != cur_bit_depth_ ||
            pcl != crop_left_ ||
            pct != crop_top_ ||
            pcr != crop_right_ ||
            pcb != crop_bottom_ ||
            peek.color_info != color_info_ ||
            (output_type_ && ((pbd == 10) != out_is_p010_));

        if (fmt_diff) {
            apply_format_metadata(peek);
            announced_format_ = true;
            stream_change_pending_ = true;
            clear_texture_pool();
            samples[0].dwStatus = MFT_OUTPUT_DATA_BUFFER_FORMAT_CHANGE;
            say("[hevcdecoder] stream change: %ux%u crop=(%u,%u)-(%u,%u) %u-bit color=0x%08x",
                cur_w_, cur_h_, crop_left_, crop_top_, crop_right_, crop_bottom_,
                cur_bit_depth_, color_info_);
            return MF_E_TRANSFORM_STREAM_CHANGE;
        }

        if (!output_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;

        // 3. Pop frame into reusable tightly-packed Y+UV staging buffer.
        if (peek.out_size == 0) return E_FAIL;
        if (staging_.size() < peek.out_size) staging_.resize(peek.out_size);

        hevc::Escape pop{};
        pop.op = hevc::Op::PopFrame;
        pop.handle = handle_;
        pop.out_ptr = reinterpret_cast<uint64_t>(staging_.data());
        pop.out_capacity = static_cast<uint32_t>(staging_.size());
        pop.y_stride = 0;
        pop.uv_stride = 0;
        if (!call_escape(pop) || pop.status != hevc::Status::Ok || !pop.has_frame) {
            say("[hevcdecoder] PopFrame failed status=%u need=%u cap=%u",
                pop.status, pop.out_size, pop.out_capacity);
            return E_FAIL;
        }
        ready_frames_ = pop.ready_frames;

        // 4. Wrap decoded Y+UV in either a D3D11 DXGI surface buffer or a CPU memory buffer.
        IMFMediaBuffer* media_buf = nullptr;
        HRESULT hr = dxgi_mgr_ ? create_d3d11_output_buffer(pop, &media_buf)
                               : create_sw_output_buffer(pop, &media_buf);
        if (FAILED(hr) || !media_buf) return FAILED(hr) ? hr : E_FAIL;

        IMFSample* out_sample = samples[0].pSample;
        bool allocated_sample = false;
        if (out_sample) {
            out_sample->RemoveAllBuffers();
        } else {
            hr = MFCreateSample(&out_sample);
            if (FAILED(hr) || !out_sample) {
                media_buf->Release();
                return FAILED(hr) ? hr : E_FAIL;
            }
            allocated_sample = true;
        }

        hr = out_sample->AddBuffer(media_buf);
        media_buf->Release();
        if (FAILED(hr)) {
            if (allocated_sample) out_sample->Release();
            return hr;
        }

        out_sample->SetSampleTime(pop.pts);
        if (pop.duration > 0) out_sample->SetSampleDuration(pop.duration);
        if (pop.flags & hevc::kFlagKeyFrame)
            out_sample->SetUINT32(kMFSampleExtension_CleanPoint, 1);

        if (allocated_sample) samples[0].pSample = out_sample;
        return S_OK;
    }

private:
    void apply_format_metadata(const hevc::Escape& esc) {
        if (esc.width >= 16 && esc.height >= 16) {
            cur_w_ = esc.width;
            cur_h_ = esc.height;
        }
        crop_left_ = esc.crop_left;
        crop_top_ = esc.crop_top;
        crop_right_ = (esc.crop_right > esc.crop_left && esc.crop_right <= cur_w_)
                          ? esc.crop_right
                          : cur_w_;
        crop_bottom_ = (esc.crop_bottom > esc.crop_top && esc.crop_bottom <= cur_h_)
                           ? esc.crop_bottom
                           : cur_h_;
        cur_bit_depth_ = (esc.bit_depth == 10) ? 10u : 8u;
        color_info_ = esc.color_info;
        format_known_ = true;
    }

    HRESULT build_output_media_type(bool is_p010, IMFMediaType** pp_type) const {
        IMFMediaType* mt = nullptr;
        HRESULT hr = MFCreateMediaType(&mt);
        if (FAILED(hr)) return hr;

        uint32_t w = (cur_w_ + 1u) & ~1u;
        uint32_t h = (cur_h_ + 1u) & ~1u;
        uint32_t bpc = is_p010 ? 2u : 1u;
        uint32_t stride = w * bpc;
        uint32_t sample_size = stride * h + stride * (h / 2u);

        mt->SetGUID(kMF_MT_MAJOR_TYPE, kMFMediaType_Video);
        mt->SetGUID(kMF_MT_SUBTYPE, is_p010 ? kMFVideoFormat_P010 : kMFVideoFormat_NV12);
        mt->SetUINT64(kMF_MT_FRAME_SIZE, pack_u32_pair(w, h));
        mt->SetUINT32(kMF_MT_DEFAULT_STRIDE, stride);
        mt->SetUINT32(kMF_MT_SAMPLE_SIZE, sample_size);
        mt->SetUINT32(kMF_MT_FIXED_SIZE_SAMPLES, 1);
        mt->SetUINT32(kMF_MT_ALL_SAMPLES_INDEPENDENT, 1);
        mt->SetUINT32(kMF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
        mt->SetUINT64(kMF_MT_FRAME_RATE, pack_u32_pair(fps_num_, fps_den_));
        mt->SetUINT64(kMF_MT_PIXEL_ASPECT_RATIO, pack_u32_pair(par_num_, par_den_));

        MFVideoArea area{};
        area.OffsetX.value = static_cast<short>(crop_left_);
        area.OffsetX.fract = 0;
        area.OffsetY.value = static_cast<short>(crop_top_);
        area.OffsetY.fract = 0;
        area.Area.cx = static_cast<LONG>(crop_right_ > crop_left_ ? (crop_right_ - crop_left_) : w);
        area.Area.cy = static_cast<LONG>(crop_bottom_ > crop_top_ ? (crop_bottom_ - crop_top_) : h);
        mt->SetBlob(kMF_MT_MINIMUM_DISPLAY_APERTURE,
                    reinterpret_cast<const UINT8*>(&area), sizeof area);
        mt->SetBlob(kMF_MT_GEOMETRIC_APERTURE,
                    reinterpret_cast<const UINT8*>(&area), sizeof area);

        if (color_info_ != 0) {
            uint32_t prim = map_iso_primaries_to_mf(color_info_ & 0xFFu);
            uint32_t xfer = map_iso_transfer_to_mf((color_info_ >> 8) & 0xFFu);
            uint32_t mtx = map_iso_matrix_to_mf((color_info_ >> 16) & 0xFFu);
            uint32_t full = (color_info_ >> 24) & 1u;
            if (prim) mt->SetUINT32(kMF_MT_VIDEO_PRIMARIES, prim);
            if (xfer) mt->SetUINT32(kMF_MT_TRANSFER_FUNCTION, xfer);
            if (mtx) mt->SetUINT32(kMF_MT_YUV_MATRIX, mtx);
            mt->SetUINT32(kMF_MT_VIDEO_NOMINAL_RANGE, full ? 1u : 2u);
        }

        *pp_type = mt;
        return S_OK;
    }

    void clear_texture_pool() {
        for (ID3D11Texture2D* t : tex_pool_) {
            if (t) t->Release();
        }
        tex_pool_.clear();
        pool_w_ = pool_h_ = 0;
        pool_fmt_ = DXGI_FORMAT_UNKNOWN;
        pool_bind_ = 0;
        pool_misc_ = 0;
    }

    void release_d3d_resources() {
        clear_texture_pool();
        if (dxgi_mgr_ && dev_handle_) {
            dxgi_mgr_->CloseDeviceHandle(dev_handle_);
            dev_handle_ = nullptr;
        }
        if (dxgi_mgr_) {
            dxgi_mgr_->Release();
            dxgi_mgr_ = nullptr;
        }
    }

    HRESULT set_d3d_manager(IUnknown* unk) {
        release_d3d_resources();
        if (!unk) return S_OK;

        IMFDXGIDeviceManager* mgr = nullptr;
        HRESULT hr = unk->QueryInterface(kIID_IMFDXGIDeviceManager, reinterpret_cast<void**>(&mgr));
        if (FAILED(hr) || !mgr) return FAILED(hr) ? hr : E_NOINTERFACE;

        HANDLE hdev = nullptr;
        hr = mgr->OpenDeviceHandle(&hdev);
        if (FAILED(hr) || !hdev) {
            mgr->Release();
            return FAILED(hr) ? hr : E_FAIL;
        }
        dxgi_mgr_ = mgr;
        dev_handle_ = hdev;
        return S_OK;
    }

    HRESULT create_d3d11_output_buffer(const hevc::Escape& pop, IMFMediaBuffer** pp_buf) {
        *pp_buf = nullptr;
        if (!dxgi_mgr_ || !dev_handle_) return E_UNEXPECTED;

        ID3D11Device* dev = nullptr;
        HRESULT hr = dxgi_mgr_->LockDevice(dev_handle_, kIID_ID3D11Device,
                                           reinterpret_cast<void**>(&dev), TRUE);
        if (hr == DXGI_ERROR_DEVICE_REMOVED || hr == MF_E_DXGI_NEW_VIDEO_DEVICE) {
            dxgi_mgr_->CloseDeviceHandle(dev_handle_);
            dev_handle_ = nullptr;
            clear_texture_pool();
            hr = dxgi_mgr_->OpenDeviceHandle(&dev_handle_);
            if (SUCCEEDED(hr) && dev_handle_) {
                hr = dxgi_mgr_->LockDevice(dev_handle_, kIID_ID3D11Device,
                                           reinterpret_cast<void**>(&dev), TRUE);
            }
        }
        if (FAILED(hr) || !dev) {
            say("[hevcdecoder] LockDevice failed hr=0x%08x", static_cast<unsigned>(hr));
            return FAILED(hr) ? hr : E_FAIL;
        }

        uint32_t tex_w = (pop.width + 1u) & ~1u;
        uint32_t tex_h = (pop.height + 1u) & ~1u;
        DXGI_FORMAT fmt = (pop.bit_depth == 10) ? DXGI_FORMAT_P010 : DXGI_FORMAT_NV12;

        UINT32 bind_flags = D3D11_BIND_DECODER | D3D11_BIND_SHADER_RESOURCE;
        UINT32 shared_keyed = 0, shared_nomutex = 0;
        if (out_attrs_) {
            UINT32 bf = 0;
            if (SUCCEEDED(out_attrs_->GetUINT32(kMF_SA_D3D11_BINDFLAGS, &bf)) && bf != 0)
                bind_flags = bf | D3D11_BIND_SHADER_RESOURCE;
            out_attrs_->GetUINT32(kMF_SA_D3D11_SHARED, &shared_keyed);
            out_attrs_->GetUINT32(kMF_SA_D3D11_SHARED_WITHOUT_MUTEX, &shared_nomutex);
        }
        UINT misc_flags = 0;
        if (shared_keyed) misc_flags = D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX;
        else if (shared_nomutex) misc_flags = D3D11_RESOURCE_MISC_SHARED;

        if (pool_w_ != tex_w || pool_h_ != tex_h || pool_fmt_ != fmt ||
            pool_bind_ != bind_flags || pool_misc_ != misc_flags) {
            clear_texture_pool();
            pool_w_ = tex_w;
            pool_h_ = tex_h;
            pool_fmt_ = fmt;
            pool_bind_ = bind_flags;
            pool_misc_ = misc_flags;
        }

        // Reuse any pooled texture whose refcount == 1 (owned exclusively by our pool).
        ID3D11Texture2D* tex = nullptr;
        for (ID3D11Texture2D* cand : tex_pool_) {
            if (!cand) continue;
            cand->AddRef();
            ULONG rc = cand->Release();
            if (rc == 1) {
                tex = cand;
                tex->AddRef();
                break;
            }
        }

        if (!tex) {
            D3D11_TEXTURE2D_DESC desc{};
            desc.Width = tex_w;
            desc.Height = tex_h;
            desc.MipLevels = 1;
            desc.ArraySize = 1;
            desc.Format = fmt;
            desc.SampleDesc.Count = 1;
            desc.Usage = D3D11_USAGE_DEFAULT;
            desc.BindFlags = bind_flags;
            desc.MiscFlags = misc_flags;

            hr = dev->CreateTexture2D(&desc, nullptr, &tex);
            if (FAILED(hr) && (bind_flags & D3D11_BIND_DECODER)) {
                // Retry without D3D11_BIND_DECODER if runtime rejects that flag combination.
                desc.BindFlags = D3D11_BIND_SHADER_RESOURCE;
                hr = dev->CreateTexture2D(&desc, nullptr, &tex);
            }
            if (FAILED(hr) || !tex) {
                say("[hevcdecoder] CreateTexture2D(%ux%u fmt=%u) failed hr=0x%08x",
                    tex_w, tex_h, unsigned(fmt), static_cast<unsigned>(hr));
                dev->Release();
                dxgi_mgr_->UnlockDevice(dev_handle_, FALSE);
                return FAILED(hr) ? hr : E_FAIL;
            }
            if (tex_pool_.size() < kMaxTexturePool) {
                tex->AddRef();
                tex_pool_.push_back(tex);
            }
        }

        ID3D11DeviceContext* ctx = nullptr;
        dev->GetImmediateContext(&ctx);
        if (ctx) {
            ctx->UpdateSubresource(tex, 0, nullptr, staging_.data(), pop.y_stride, pop.out_size);
            ctx->Release();
        }

        hr = MFCreateDXGISurfaceBuffer(kIID_ID3D11Texture2D, tex, 0, FALSE, pp_buf);
        if (SUCCEEDED(hr) && *pp_buf) {
            IMF2DBuffer* buf2d = nullptr;
            DWORD plane_len = pop.out_size;
            if (SUCCEEDED((*pp_buf)->QueryInterface(IID_IMF2DBuffer, reinterpret_cast<void**>(&buf2d))) && buf2d) {
                buf2d->GetContiguousLength(&plane_len);
                buf2d->Release();
            }
            (*pp_buf)->SetCurrentLength(plane_len);
        }

        tex->Release();
        dev->Release();
        dxgi_mgr_->UnlockDevice(dev_handle_, FALSE);
        return hr;
    }

    HRESULT create_sw_output_buffer(const hevc::Escape& pop, IMFMediaBuffer** pp_buf) {
        *pp_buf = nullptr;
        IMFMediaBuffer* mb = nullptr;
        HRESULT hr = MFCreateMemoryBuffer(pop.out_size, &mb);
        if (FAILED(hr) || !mb) return FAILED(hr) ? hr : E_FAIL;
        BYTE* dst = nullptr;
        hr = mb->Lock(&dst, nullptr, nullptr);
        if (FAILED(hr)) {
            mb->Release();
            return hr;
        }
        memcpy(dst, staging_.data(), pop.out_size);
        mb->Unlock();
        mb->SetCurrentLength(pop.out_size);
        *pp_buf = mb;
        return S_OK;
    }

    std::atomic<ULONG> refs_{1};
    std::atomic<IUnknown*> marshal_{nullptr};
    SRWLOCK lock_ = SRWLOCK_INIT;

    uint32_t handle_ = 0;
    uint32_t host_caps_ = 0;
    uint32_t ready_frames_ = 0;

    IMFAttributes* attrs_ = nullptr;
    IMFAttributes* out_attrs_ = nullptr;
    IMFMediaType* input_type_ = nullptr;
    IMFMediaType* output_type_ = nullptr;

    IMFDXGIDeviceManager* dxgi_mgr_ = nullptr;
    HANDLE dev_handle_ = nullptr;
    std::vector<ID3D11Texture2D*> tex_pool_;
    uint32_t pool_w_ = 0, pool_h_ = 0;
    DXGI_FORMAT pool_fmt_ = DXGI_FORMAT_UNKNOWN;
    UINT32 pool_bind_ = 0;
    UINT pool_misc_ = 0;

    uint32_t cur_w_ = 1920, cur_h_ = 1080;
    uint32_t crop_left_ = 0, crop_top_ = 0, crop_right_ = 1920, crop_bottom_ = 1080;
    uint32_t cur_bit_depth_ = 8;
    uint32_t color_info_ = 0;
    uint32_t fps_num_ = 30, fps_den_ = 1;
    uint32_t par_num_ = 1, par_den_ = 1;

    bool format_known_ = false;
    bool announced_format_ = false;
    bool stream_change_pending_ = false;
    bool out_is_p010_ = false;

    std::vector<uint8_t> staging_;
};

// ---- Class Factory --------------------------------------------------------------------------

class HevcClassFactory final : public IClassFactory {
public:
    HevcClassFactory() { ++g_objects; }
    ~HevcClassFactory() { --g_objects; }

    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG n = --refs_;
        if (!n) delete this;
        return n;
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IClassFactory)) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* outer, REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;

        auto* mft = new HevcDecoderMft();
        HRESULT hr = mft->init();
        if (FAILED(hr)) {
            mft->Release();
            return hr;
        }
        hr = mft->QueryInterface(riid, ppv);
        mft->Release();
        return hr;
    }

    HRESULT STDMETHODCALLTYPE LockServer(BOOL lock) override {
        if (lock) ++g_objects;
        else --g_objects;
        return S_OK;
    }

private:
    std::atomic<ULONG> refs_{1};
};

}  // namespace

extern "C" {

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, void*) {
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(hinst);
    return TRUE;
}

HRESULT WINAPI HevcDllGetClassObject(REFCLSID clsid, REFIID riid, void** ppv) {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (!IsEqualCLSID(clsid, kCLSID_CMSH265DecoderMFT)) return CLASS_E_CLASSNOTAVAILABLE;

    auto* factory = new HevcClassFactory();
    HRESULT hr = factory->QueryInterface(riid, ppv);
    factory->Release();
    return hr;
}

HRESULT WINAPI HevcDllCanUnloadNow() {
    return g_objects.load() == 0 ? S_OK : S_FALSE;
}

}  // extern "C"
