// The process that handles host audio (Android AAudio, macOS CoreAudio, or Linux PipeWire/ALSA).
// It mixes what the session's programs play into one stream, feeds loopback capture streams, and
// hands the microphone to those that record. The kernel starts it when a stream starts to run
// (kernel/src/win32k/host.cpp), with the session's sound memory as descriptor 3; when nothing has
// run for a while it ends by itself.
//
// POCKETNT_SOUND=file.wav writes what would be heard into a file instead, at the same speed.
#if defined(__ANDROID__)
#include <aaudio/AAudio.h>
#elif defined(__APPLE__)
#include <AudioToolbox/AudioToolbox.h>
#else
#if defined(PNT_USE_PIPEWIRE)
#include <pipewire/pipewire.h>
#include <spa/param/audio/format-utils.h>
#endif
#if defined(PNT_USE_ALSA)
#include <alsa/asoundlib.h>
#endif
#include <thread>
#include <vector>
#endif

#include <errno.h>
#if defined(__APPLE__)
#include <os/os_sync_wait_on_address.h>
#else
#include <linux/futex.h>
#include <sys/syscall.h>
#endif
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <bit>
#include <memory>

#include "device.hpp"

using namespace sound;

Shared* g_shared;

namespace {

std::atomic<bool> g_failed{false};  // a stream broke off: open it anew

long futex_wait(std::atomic<uint32_t>& w, uint32_t val, const timespec* ts = nullptr) {
#if defined(__APPLE__)
    void* addr = reinterpret_cast<uint32_t*>(&w);
    if (!ts) {
        return os_sync_wait_on_address(addr, static_cast<uint64_t>(val), sizeof(uint32_t),
                                       OS_SYNC_WAIT_ON_ADDRESS_SHARED);
    }
    if (ts->tv_sec < 0 || (ts->tv_sec == 0 && ts->tv_nsec <= 0)) {
        errno = ETIMEDOUT;
        return -1;
    }
    uint64_t ns = static_cast<uint64_t>(ts->tv_sec) * 1000000000ull + static_cast<uint64_t>(ts->tv_nsec);
    return os_sync_wait_on_address_with_timeout(addr, static_cast<uint64_t>(val), sizeof(uint32_t),
                                                OS_SYNC_WAIT_ON_ADDRESS_SHARED,
                                                OS_CLOCK_MACH_ABSOLUTE_TIME, ns);
#else
    return syscall(SYS_futex, reinterpret_cast<uint32_t*>(&w), FUTEX_WAIT, val, ts, nullptr, 0);
#endif
}

long futex_wake(std::atomic<uint32_t>& w, uint32_t n) {
#if defined(__APPLE__)
    if (n == 0) return 0;
    void* addr = reinterpret_cast<uint32_t*>(&w);
    int r = (n == 1)
                ? os_sync_wake_by_address_any(addr, sizeof(uint32_t), OS_SYNC_WAKE_BY_ADDRESS_SHARED)
                : os_sync_wake_by_address_all(addr, sizeof(uint32_t), OS_SYNC_WAKE_BY_ADDRESS_SHARED);
    if (r < 0 && errno == ENOENT) return 0;
    return r < 0 ? -1 : static_cast<long>(n);
#else
    return syscall(SYS_futex, reinterpret_cast<uint32_t*>(&w), FUTEX_WAKE, n, nullptr, nullptr, 0);
#endif
}

float value(const std::atomic<uint32_t>& bits) { return std::bit_cast<float>(bits.load(std::memory_order_relaxed)); }

constexpr uint32_t kRamp = 64;  // ~1.3 ms fade: prevents clicks on start, stop, underrun, and gain steps

struct MixState {
    uint32_t pid = 0;
    bool active = false;
    bool priming = false;
    uint32_t preroll = 0;
    uint32_t waited = 0;
    uint32_t stale = 0;
    uint64_t last_avail = 0;
    uint32_t fade_in = 0;
    float last_l = 0, last_r = 0;
    float gain[2] = {1.0f, 1.0f};
};
MixState g_mix[kStreams];
float g_master_gain = 1.0f;

void fade_tail(Frame* out, uint32_t n, float l, float r) {
    if (l == 0 && r == 0) return;
    const uint32_t len = std::min(n, kRamp);
    for (uint32_t j = 0; j < len; ++j) {
        const float w = float(len - j) / float(len + 1);
        out[j].left += l * w;
        out[j].right += r * w;
    }
}

void capture_loopback(const Frame* mixed, uint32_t n) {
    for (uint32_t i = 0; i < kStreams; ++i) {
        Stream& s = g_shared->streams[i];
        if (!s.pid || !s.running || s.recording != 2) continue;
        s.restart.exchange(0, std::memory_order_acq_rel);
        uint64_t at = s.written;
        Frame* ring = sound::ring(g_shared, i);
        float left = value(s.gain[0]), right = value(s.gain[1]), peak[2] = {};
        uint32_t k = static_cast<uint32_t>(std::min<uint64_t>(n, kRingFrames - std::min<uint64_t>(at - s.read, kRingFrames)));
        for (uint32_t j = 0; j < k; ++j) {
            Frame f{mixed[j].left * left, mixed[j].right * right};
            peak[0] = std::max(peak[0], fabsf(f.left));
            peak[1] = std::max(peak[1], fabsf(f.right));
            ring[(at + j) % kRingFrames] = f;
        }
        for (int c = 0; c < 2; ++c) s.peak[c] = std::bit_cast<uint32_t>(peak[c]);
        s.written.compare_exchange_strong(at, at + k);
    }
}

uint64_t now_ns() {
    timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000ull + t.tv_nsec;
}

struct Wav {
    FILE* f = nullptr;
    uint32_t bytes = 0;
    explicit Wav(const char* path) : f(path ? fopen(path, "wb") : nullptr) { header(); }
    ~Wav() {
        if (f) {
            header();
            fclose(f);
        }
    }
    void header() {
        if (!f) return;
        struct {
            char riff[4] = {'R', 'I', 'F', 'F'};
            uint32_t size;
            char wave[8] = {'W', 'A', 'V', 'E', 'f', 'm', 't', ' '};
            uint32_t fmt = 16;
            uint16_t tag = 1, channels = 2;
            uint32_t rate = kRate, per_second = kRate * 4;
            uint16_t align = 4, bits = 16;
            char data[4] = {'d', 'a', 't', 'a'};
            uint32_t data_bytes;
        } h;
        h.size = 36 + bytes;
        h.data_bytes = bytes;
        fseek(f, 0, SEEK_SET);
        fwrite(&h, sizeof h, 1, f);
        fseek(f, 0, SEEK_END);
        fflush(f);
    }
    void add(const Frame* frames, uint32_t n) {
        if (!f) return;
        int16_t pcm[kPeriod * 2];
        for (uint32_t i = 0; i < n; ++i) {
            pcm[i * 2] = static_cast<int16_t>(std::clamp(frames[i].left, -1.f, 1.f) * 32767);
            pcm[i * 2 + 1] = static_cast<int16_t>(std::clamp(frames[i].right, -1.f, 1.f) * 32767);
        }
        fwrite(pcm, 4, n, f);
        bytes += n * 4;
    }
};

}  // namespace

void ticked() {
    g_shared->tick.fetch_add(1);
    futex_wake(g_shared->tick, 0x7FFFFFFF);
}

void broke() {
    g_failed = true;
    g_shared->wake.fetch_add(1);
    futex_wake(g_shared->wake, 1);
}

void mix(Frame* out, uint32_t n) {
    memset(out, 0, n * sizeof(Frame));
    for (uint32_t i = 0; i < kStreams; ++i) {
        Stream& s = g_shared->streams[i];
        MixState& st = g_mix[i];
        const uint32_t pid = s.pid.load(std::memory_order_acquire);
        const bool restarted = s.restart.exchange(0, std::memory_order_acq_rel) != 0;
        if (!pid || s.recording != 0) {
            if (st.active) fade_tail(out, n, st.last_l, st.last_r);
            st = {};
            continue;
        }
        if (pid != st.pid || restarted) {
            if (st.active) fade_tail(out, n, st.last_l, st.last_r);
            st = {};
            st.pid = pid;
            st.gain[0] = value(s.gain[0]);
            st.gain[1] = value(s.gain[1]);
            st.fade_in = kRamp;
        }
        if (!s.running.load(std::memory_order_acquire)) {
            if (st.active) fade_tail(out, n, st.last_l, st.last_r);
            st.active = false;
            st.priming = st.preroll > 0;
            st.waited = 0;
            st.stale = 0;
            st.last_avail = 0;
            st.last_l = st.last_r = 0;
            st.fade_in = kRamp;
            continue;
        }
        const uint64_t at = s.read.load(std::memory_order_acquire);
        const uint64_t there = s.written.load(std::memory_order_acquire);
        const uint64_t avail = there > at ? there - at : 0;
        // A stream that fell behind rebuilds a small cushion before resuming; release once the client
        // stops adding frames for >1.5 periods (buffer full or short sound).
        if (st.priming) {
            if (avail == 0) {
                for (int c = 0; c < 2; ++c) s.peak[c] = 0;
                continue;
            }
            if (st.waited > 0 && avail <= st.last_avail) st.stale += n;
            else st.stale = 0;
            const bool stuck = st.stale >= kPeriod + kPeriod / 2;
            if (avail < st.preroll && !stuck && st.waited < st.preroll + kPeriod * 2) {
                st.last_avail = avail;
                st.waited += n;
                for (int c = 0; c < 2; ++c) s.peak[c] = 0;
                continue;
            }
            st.priming = false;
            st.waited = 0;
            st.stale = 0;
            st.last_avail = 0;
        }
        if (avail == 0) {
            if (st.active) {
                fade_tail(out, n, st.last_l, st.last_r);
                st.active = false;
                st.last_l = st.last_r = 0;
                st.fade_in = kRamp;
                st.preroll = std::min<uint32_t>(kPeriod * 3, st.preroll + kPeriod);
                st.priming = true;
                st.waited = 0;
                st.stale = 0;
                st.last_avail = 0;
            }
            for (int c = 0; c < 2; ++c) s.peak[c] = 0;
            continue;
        }
        const uint32_t k = static_cast<uint32_t>(std::min<uint64_t>(n, avail));
        const Frame* ring = sound::ring(g_shared, i);
        const float target_l = value(s.gain[0]), target_r = value(s.gain[1]);
        const float start_l = st.gain[0], start_r = st.gain[1];
        const uint32_t gain_ramp = (target_l != start_l || target_r != start_r) ? std::min(k, kRamp) : 0;
        float peak[2] = {};
        float last_l = st.last_l, last_r = st.last_r;
        for (uint32_t j = 0; j < k; ++j) {
            const Frame& f = ring[(at + j) % kRingFrames];
            peak[0] = std::max(peak[0], fabsf(f.left));
            peak[1] = std::max(peak[1], fabsf(f.right));
            float gl = target_l, gr = target_r;
            if (gain_ramp && j < gain_ramp) {
                const float t = float(j + 1) / float(gain_ramp);
                gl = start_l + (target_l - start_l) * t;
                gr = start_r + (target_r - start_r) * t;
            }
            float env = 1.0f;
            if (st.fade_in > 0) {
                env = float(kRamp - st.fade_in + 1) / float(kRamp);
                --st.fade_in;
            }
            last_l = f.left * gl * env;
            last_r = f.right * gr * env;
            out[j].left += last_l;
            out[j].right += last_r;
        }
        st.gain[0] = target_l;
        st.gain[1] = target_r;
        st.last_l = last_l;
        st.last_r = last_r;
        st.active = true;
        if (k < n) {
            fade_tail(out + k, n - k, last_l, last_r);
            st.active = false;
            st.last_l = st.last_r = 0;
            st.fade_in = kRamp;
            st.preroll = std::min<uint32_t>(kPeriod * 3, st.preroll + kPeriod);
            st.priming = true;
            st.waited = 0;
            st.stale = 0;
            st.last_avail = 0;
        }
        for (int c = 0; c < 2; ++c) s.peak[c] = std::bit_cast<uint32_t>(peak[c]);
        uint64_t expected = at;
        s.read.compare_exchange_strong(expected, at + k);  // not if it was reset meanwhile
    }
    Shared::Level& all = g_shared->level[0];
    const float target_gain = all.mute ? 0 : value(all.gain);
    const float start_gain = g_master_gain;
    const uint32_t master_ramp = target_gain != start_gain ? std::min(n, kRamp) : 0;
    float peak[2] = {};
    for (uint32_t j = 0; j < n; ++j) {
        float gain = target_gain;
        if (master_ramp && j < master_ramp) gain = start_gain + (target_gain - start_gain) * (float(j + 1) / float(master_ramp));
        out[j].left = std::clamp(out[j].left * gain, -1.0f, 1.0f);
        out[j].right = std::clamp(out[j].right * gain, -1.0f, 1.0f);
        peak[0] = std::max(peak[0], fabsf(out[j].left));
        peak[1] = std::max(peak[1], fabsf(out[j].right));
    }
    g_master_gain = target_gain;
    for (int c = 0; c < 2; ++c) all.peak[c] = std::bit_cast<uint32_t>(peak[c]);
    capture_loopback(out, n);
}

void record(const float* mono, uint32_t n) {
    Shared::Level& all = g_shared->level[1];
    const float gain_all = all.mute ? 0 : value(all.gain);
    float peak_all = 0;
    for (uint32_t j = 0; mono && j < n; ++j) peak_all = std::max(peak_all, fabsf(mono[j] * gain_all));
    for (auto& p : all.peak) p = std::bit_cast<uint32_t>(peak_all);
    for (uint32_t i = 0; i < kStreams; ++i) {
        Stream& s = g_shared->streams[i];
        if (!s.pid || !s.running || s.recording != 1) continue;
        uint64_t at = s.written;
        Frame* ring = sound::ring(g_shared, i);
        float gain = value(s.gain[0]) * gain_all, peak = 0;
        // Who does not fetch what was recorded loses the newest.
        uint32_t k = static_cast<uint32_t>(std::min<uint64_t>(n, kRingFrames - std::min<uint64_t>(at - s.read, kRingFrames)));
        for (uint32_t j = 0; j < k; ++j) {
            float v = mono ? mono[j] * gain : 0;
            peak = std::max(peak, fabsf(v));
            ring[(at + j) % kRingFrames] = {v, v};
        }
        for (int c = 0; c < 2; ++c) s.peak[c] = std::bit_cast<uint32_t>(peak);
        s.written = at + k;
    }
}

#if !defined(PNT_SOUND_EXTERNAL_DEVICE)

namespace {

#if defined(__ANDROID__)

struct AAudioDevice final : Device {
    AAudioStream* s = nullptr;
    explicit AAudioDevice(AAudioStream* s) : s(s) {}
    ~AAudioDevice() override {
        if (s) {
            AAudioStream_requestStop(s);
            AAudioStream_close(s);
        }
    }
};

aaudio_data_callback_result_t play_callback(AAudioStream*, void*, void* data, int32_t n) {
    mix(static_cast<Frame*>(data), static_cast<uint32_t>(n));
    ticked();
    return AAUDIO_CALLBACK_RESULT_CONTINUE;
}

aaudio_data_callback_result_t record_callback(AAudioStream*, void*, void* data, int32_t n) {
    record(static_cast<const float*>(data), static_cast<uint32_t>(n));
    ticked();
    return AAUDIO_CALLBACK_RESULT_CONTINUE;
}

void error_callback(AAudioStream*, void*, aaudio_result_t) { broke(); }

AAudioStream* try_stream(bool recording, bool low_latency) {
    AAudioStreamBuilder* b = nullptr;
    if (AAudio_createStreamBuilder(&b) != AAUDIO_OK) return nullptr;
    AAudioStreamBuilder_setDirection(b, recording ? AAUDIO_DIRECTION_INPUT : AAUDIO_DIRECTION_OUTPUT);
    AAudioStreamBuilder_setSampleRate(b, kRate);
    AAudioStreamBuilder_setChannelCount(b, recording ? 1 : 2);
    AAudioStreamBuilder_setFormat(b, AAUDIO_FORMAT_PCM_FLOAT);
    AAudioStreamBuilder_setSharingMode(b, AAUDIO_SHARING_MODE_SHARED);
    if (low_latency) AAudioStreamBuilder_setPerformanceMode(b, AAUDIO_PERFORMANCE_MODE_LOW_LATENCY);
    AAudioStreamBuilder_setFramesPerDataCallback(b, kPeriod);
    AAudioStreamBuilder_setDataCallback(b, recording ? record_callback : play_callback, nullptr);
    AAudioStreamBuilder_setErrorCallback(b, error_callback, nullptr);
    if (!recording) {
        AAudioStreamBuilder_setUsage(b, AAUDIO_USAGE_MEDIA);
        AAudioStreamBuilder_setContentType(b, AAUDIO_CONTENT_TYPE_MUSIC);
    }
    AAudioStream* s = nullptr;
    aaudio_result_t r = AAudioStreamBuilder_openStream(b, &s);
    AAudioStreamBuilder_delete(b);
    const char* stage = r == AAUDIO_OK ? "start" : "open";
    if (r == AAUDIO_OK) r = AAudioStream_requestStart(s);
    if (r != AAUDIO_OK) {
        fprintf(stderr, "[sound] %s %s (%s): %s\n", stage, recording ? "microphone" : "speaker",
                low_latency ? "low latency" : "default", AAudio_convertResultToText(r));
        if (s) AAudioStream_close(s);
        return nullptr;
    }
    if (!recording) {
        int32_t burst = AAudioStream_getFramesPerBurst(s);
        if (burst > 0) AAudioStream_setBufferSizeInFrames(s, burst * 2);
        int32_t buf = AAudioStream_getBufferSizeInFrames(s);
        g_shared->latency = buf > 0 ? static_cast<uint32_t>(buf) : kPeriod * 2;
    }
    return s;
}

#elif defined(__APPLE__)  // macOS: CoreAudio AudioQueue backend

struct CoreAudioDevice final : Device {
    static constexpr uint32_t kNumBufs = 3;
    AudioQueueRef queue = nullptr;
    AudioQueueBufferRef bufs[kNumBufs]{};
    bool recording = false;
    std::atomic<bool> stopping{false};
    std::atomic<bool> ever_running{false};
    ~CoreAudioDevice() override;
};

void ca_play_callback(void* userdata, AudioQueueRef q, AudioQueueBufferRef buf) {
    auto* s = static_cast<CoreAudioDevice*>(userdata);
    if (s->stopping.load(std::memory_order_acquire)) return;
    s->ever_running.store(true, std::memory_order_release);
    uint32_t n = buf->mAudioDataBytesCapacity / sizeof(Frame);
    if (n > 0) {
        mix(static_cast<Frame*>(buf->mAudioData), n);
        buf->mAudioDataByteSize = n * sizeof(Frame);
        if (AudioQueueEnqueueBuffer(q, buf, 0, nullptr) != noErr) {
            broke();
            return;
        }
        ticked();
    }
}

void ca_record_callback(void* userdata, AudioQueueRef q, AudioQueueBufferRef buf,
                        const AudioTimeStamp*, UInt32, const AudioStreamPacketDescription*) {
    auto* s = static_cast<CoreAudioDevice*>(userdata);
    if (s->stopping.load(std::memory_order_acquire)) return;
    s->ever_running.store(true, std::memory_order_release);
    uint32_t n = buf->mAudioDataByteSize / sizeof(float);
    if (n > 0) {
        record(static_cast<const float*>(buf->mAudioData), n);
        ticked();
    }
    if (AudioQueueEnqueueBuffer(q, buf, 0, nullptr) != noErr) broke();
}

void ca_property_listener(void* userdata, AudioQueueRef q, AudioQueuePropertyID prop) {
    auto* s = static_cast<CoreAudioDevice*>(userdata);
    if (prop != kAudioQueueProperty_IsRunning || s->stopping.load(std::memory_order_acquire)) return;
    UInt32 running = 0;
    UInt32 size = sizeof(running);
    if (AudioQueueGetProperty(q, kAudioQueueProperty_IsRunning, &running, &size) != noErr) return;
    if (running != 0) s->ever_running.store(true, std::memory_order_release);
    else if (s->ever_running.load(std::memory_order_acquire)) broke();
}

CoreAudioDevice::~CoreAudioDevice() {
    stopping.store(true, std::memory_order_release);
    if (queue) {
        AudioQueueRemovePropertyListener(queue, kAudioQueueProperty_IsRunning, ca_property_listener, this);
        AudioQueueStop(queue, true);
        AudioQueueDispose(queue, true);
        queue = nullptr;
    }
}

#else  // Linux: PipeWire with ALSA fallback

struct LinuxAudioDevice final : Device {
    bool recording = false;
#if defined(PNT_USE_PIPEWIRE)
    pw_thread_loop* pw_loop = nullptr;
    pw_stream* pw = nullptr;
    std::atomic<bool> pw_ready{false};
    std::atomic<bool> pw_error{false};
#endif
#if defined(PNT_USE_ALSA)
    snd_pcm_t* alsa = nullptr;
    bool alsa_s16 = false;
    uint32_t alsa_period = kPeriod;
    std::atomic<bool> alsa_stop{false};
    std::thread alsa_thread;
#endif
    ~LinuxAudioDevice() override {
#if defined(PNT_USE_PIPEWIRE)
        if (pw_loop) {
            pw_thread_loop_stop(pw_loop);
            if (pw) pw_stream_destroy(pw);
            pw_thread_loop_destroy(pw_loop);
        }
#endif
#if defined(PNT_USE_ALSA)
        if (alsa) {
            alsa_stop.store(true, std::memory_order_release);
            if (alsa_thread.joinable()) alsa_thread.join();
            snd_pcm_drop(alsa);
            snd_pcm_close(alsa);
        }
#endif
    }
};

#if defined(PNT_USE_PIPEWIRE)

void pw_on_state_changed(void* userdata, pw_stream_state, pw_stream_state state, const char* err) {
    auto* s = static_cast<LinuxAudioDevice*>(userdata);
    if (state == PW_STREAM_STATE_STREAMING || state == PW_STREAM_STATE_PAUSED) {
        s->pw_ready.store(true, std::memory_order_release);
        pw_thread_loop_signal(s->pw_loop, false);
    } else if (state == PW_STREAM_STATE_ERROR) {
        fprintf(stderr, "[sound] pipewire %s error: %s\n", s->recording ? "capture" : "playback", err ? err : "unknown");
        s->pw_error.store(true, std::memory_order_release);
        pw_thread_loop_signal(s->pw_loop, false);
        broke();
    }
}

void pw_on_process(void* userdata) {
    auto* s = static_cast<LinuxAudioDevice*>(userdata);
    pw_buffer* b = pw_stream_dequeue_buffer(s->pw);
    if (!b) return;
    spa_buffer* buf = b->buffer;
    spa_data& d = buf->datas[0];
    if (!d.data) {
        pw_stream_queue_buffer(s->pw, b);
        return;
    }
    if (!s->recording) {
        uint32_t max_frames = d.maxsize / sizeof(Frame);
#if PW_CHECK_VERSION(0, 3, 49)
        uint32_t n = b->requested ? static_cast<uint32_t>(b->requested) : kPeriod;
#else
        uint32_t n = kPeriod;
#endif
        n = std::min(n, max_frames);
        if (n > 0) {
            mix(static_cast<Frame*>(d.data), n);
            d.chunk->offset = 0;
            d.chunk->stride = sizeof(Frame);
            d.chunk->size = n * sizeof(Frame);
            ticked();
        }
    } else {
        uint32_t n = d.chunk->size / sizeof(float);
        if (n > 0) {
            const auto* ptr = reinterpret_cast<const float*>(static_cast<const uint8_t*>(d.data) + d.chunk->offset);
            record(ptr, n);
            ticked();
        }
    }
    pw_stream_queue_buffer(s->pw, b);
}

const pw_stream_events kPwEvents = [] {
    pw_stream_events ev{};
    ev.version = PW_VERSION_STREAM_EVENTS;
    ev.state_changed = pw_on_state_changed;
    ev.process = pw_on_process;
    return ev;
}();

std::unique_ptr<Device> open_pipewire(bool recording) {
    static bool pw_inited = false;
    if (!pw_inited) {
        pw_init(nullptr, nullptr);
        pw_inited = true;
    }
    auto s = std::make_unique<LinuxAudioDevice>();
    s->recording = recording;
    s->pw_loop = pw_thread_loop_new(recording ? "pntsound-in" : "pntsound-out", nullptr);
    if (!s->pw_loop) return nullptr;
    pw_properties* props = pw_properties_new(
        PW_KEY_MEDIA_TYPE, "Audio",
        PW_KEY_MEDIA_CATEGORY, recording ? "Capture" : "Playback",
        PW_KEY_MEDIA_ROLE, "Music",
        PW_KEY_APP_NAME, "PocketNT",
        PW_KEY_NODE_NAME, recording ? "pocketnt-mic" : "pocketnt-audio",
        PW_KEY_NODE_LATENCY, "480/48000",
        nullptr);
    s->pw = pw_stream_new_simple(
        pw_thread_loop_get_loop(s->pw_loop),
        recording ? "PocketNT Capture" : "PocketNT Playback",
        props, &kPwEvents, s.get());
    if (!s->pw) return nullptr;
    uint8_t param_buf[1024];
    spa_pod_builder b = SPA_POD_BUILDER_INIT(param_buf, sizeof param_buf);
    spa_audio_info_raw info{};
    info.format = SPA_AUDIO_FORMAT_F32_LE;
    info.channels = recording ? 1 : 2;
    info.rate = kRate;
    const spa_pod* params[1] = {spa_format_audio_raw_build(&b, SPA_PARAM_EnumFormat, &info)};

    if (pw_thread_loop_start(s->pw_loop) < 0) return nullptr;
    pw_thread_loop_lock(s->pw_loop);
    int r = pw_stream_connect(
        s->pw,
        recording ? PW_DIRECTION_INPUT : PW_DIRECTION_OUTPUT,
        PW_ID_ANY,
        static_cast<pw_stream_flags>(PW_STREAM_FLAG_AUTOCONNECT | PW_STREAM_FLAG_MAP_BUFFERS | PW_STREAM_FLAG_RT_PROCESS),
        params, 1);
    if (r == 0 && !s->pw_ready.load() && !s->pw_error.load()) pw_thread_loop_timed_wait(s->pw_loop, 1);
    bool ok = (r == 0) && s->pw_ready.load() && !s->pw_error.load();
    pw_thread_loop_unlock(s->pw_loop);
    if (!ok) return nullptr;
    if (!recording) g_shared->latency = kPeriod * 2;
    return s;
}

#endif  // PNT_USE_PIPEWIRE

#if defined(PNT_USE_ALSA)

void alsa_worker(LinuxAudioDevice* s) {
    const uint32_t n = s->alsa_period;
    std::vector<Frame> fbuf(n);
    std::vector<float> mbuf(n);
    std::vector<int16_t> s16buf(n * (s->recording ? 1 : 2));

    while (!s->alsa_stop.load(std::memory_order_acquire)) {
        if (!s->recording) {
            mix(fbuf.data(), n);
            const void* src = fbuf.data();
            if (s->alsa_s16) {
                for (uint32_t i = 0; i < n; ++i) {
                    s16buf[i * 2] = static_cast<int16_t>(std::clamp(fbuf[i].left, -1.0f, 1.0f) * 32767.0f);
                    s16buf[i * 2 + 1] = static_cast<int16_t>(std::clamp(fbuf[i].right, -1.0f, 1.0f) * 32767.0f);
                }
                src = s16buf.data();
            }
            const uint8_t* p = static_cast<const uint8_t*>(src);
            const size_t frame_bytes = s->alsa_s16 ? 4 : sizeof(Frame);
            uint32_t left = n;
            while (left > 0 && !s->alsa_stop.load(std::memory_order_acquire)) {
                snd_pcm_sframes_t w = snd_pcm_writei(s->alsa, p, left);
                if (w < 0) {
                    if (w == -EAGAIN) {
                        usleep(1000);
                        continue;
                    }
                    int rec = snd_pcm_recover(s->alsa, static_cast<int>(w), 1);
                    if (rec < 0) {
                        fprintf(stderr, "[sound] alsa write error: %s\n", snd_strerror(rec));
                        broke();
                        return;
                    }
                    continue;
                }
                p += static_cast<size_t>(w) * frame_bytes;
                left -= static_cast<uint32_t>(w);
            }
            ticked();
        } else {
            void* dst = s->alsa_s16 ? static_cast<void*>(s16buf.data()) : static_cast<void*>(mbuf.data());
            snd_pcm_sframes_t r = snd_pcm_readi(s->alsa, dst, n);
            if (r < 0) {
                if (r == -EAGAIN) {
                    usleep(1000);
                    continue;
                }
                int rec = snd_pcm_recover(s->alsa, static_cast<int>(r), 1);
                if (rec < 0) {
                    fprintf(stderr, "[sound] alsa read error: %s\n", snd_strerror(rec));
                    broke();
                    return;
                }
                continue;
            }
            if (s->alsa_s16) {
                for (snd_pcm_sframes_t i = 0; i < r; ++i) mbuf[i] = static_cast<float>(s16buf[i]) / 32768.0f;
            }
            record(mbuf.data(), static_cast<uint32_t>(r));
            ticked();
        }
    }
}

std::unique_ptr<Device> open_alsa(bool recording) {
    const char* env_dev = getenv("POCKETNT_ALSA_DEVICE");
    const char* candidates[] = {"default", "sysdefault", "plughw:0,0", "plughw:1,0", "plughw:2,0", "plughw:3,0"};
    snd_pcm_t* pcm = nullptr;
    int err = 0;
    if (env_dev && *env_dev) {
        err = snd_pcm_open(&pcm, env_dev, recording ? SND_PCM_STREAM_CAPTURE : SND_PCM_STREAM_PLAYBACK, 0);
        if (err < 0) {
            fprintf(stderr, "[sound] alsa open %s (%s): %s\n", env_dev, recording ? "capture" : "playback", snd_strerror(err));
            return nullptr;
        }
    } else {
        for (const char* dev : candidates) {
            if (snd_pcm_open(&pcm, dev, recording ? SND_PCM_STREAM_CAPTURE : SND_PCM_STREAM_PLAYBACK, 0) == 0) break;
            pcm = nullptr;
        }
        if (!pcm) return nullptr;
    }
    snd_pcm_hw_params_t* hw = nullptr;
    snd_pcm_hw_params_alloca(&hw);
    if ((err = snd_pcm_hw_params_any(pcm, hw)) < 0 ||
        (err = snd_pcm_hw_params_set_access(pcm, hw, SND_PCM_ACCESS_RW_INTERLEAVED)) < 0) {
        snd_pcm_close(pcm);
        return nullptr;
    }
    bool use_s16 = false;
    if (snd_pcm_hw_params_set_format(pcm, hw, SND_PCM_FORMAT_FLOAT_LE) < 0) {
        if (snd_pcm_hw_params_set_format(pcm, hw, SND_PCM_FORMAT_S16_LE) < 0) {
            snd_pcm_close(pcm);
            return nullptr;
        }
        use_s16 = true;
    }
    unsigned int rate = kRate;
    snd_pcm_uframes_t period = kPeriod;
    snd_pcm_uframes_t buffer = kPeriod * 4;
    if (snd_pcm_hw_params_set_channels(pcm, hw, recording ? 1 : 2) < 0 ||
        snd_pcm_hw_params_set_rate_near(pcm, hw, &rate, nullptr) < 0 ||
        snd_pcm_hw_params_set_period_size_near(pcm, hw, &period, nullptr) < 0 ||
        snd_pcm_hw_params_set_buffer_size_near(pcm, hw, &buffer) < 0 ||
        snd_pcm_hw_params(pcm, hw) < 0 ||
        snd_pcm_prepare(pcm) < 0) {
        snd_pcm_close(pcm);
        return nullptr;
    }
    auto s = std::make_unique<LinuxAudioDevice>();
    s->recording = recording;
    s->alsa = pcm;
    s->alsa_s16 = use_s16;
    s->alsa_period = static_cast<uint32_t>(std::clamp<snd_pcm_uframes_t>(period, 64, 4096));
    if (!recording) g_shared->latency = static_cast<uint32_t>(buffer);
    s->alsa_thread = std::thread(alsa_worker, s.get());
    return s;
}

#endif  // PNT_USE_ALSA

#endif  // platform audio backend

}  // namespace

std::unique_ptr<Device> open_device(bool recording) {
    const char* backend = getenv("POCKETNT_SOUND_BACKEND");
    if (backend && strcmp(backend, "null") == 0) return nullptr;
#if defined(__ANDROID__)
    AAudioStream* raw = try_stream(recording, true);
    if (!raw) raw = try_stream(recording, false);
    if (!raw) return nullptr;
    return std::make_unique<AAudioDevice>(raw);
#elif defined(__APPLE__)
    auto s = std::make_unique<CoreAudioDevice>();
    s->recording = recording;

    AudioStreamBasicDescription fmt{};
    fmt.mSampleRate = static_cast<Float64>(kRate);
    fmt.mFormatID = kAudioFormatLinearPCM;
    fmt.mFormatFlags = kAudioFormatFlagIsFloat | kAudioFormatFlagIsPacked;
    fmt.mBitsPerChannel = 32;
    fmt.mChannelsPerFrame = recording ? 1 : 2;
    fmt.mBytesPerFrame = recording ? sizeof(float) : sizeof(Frame);
    fmt.mFramesPerPacket = 1;
    fmt.mBytesPerPacket = fmt.mBytesPerFrame;

    OSStatus st = recording
                      ? AudioQueueNewInput(&fmt, ca_record_callback, s.get(), nullptr, nullptr, 0, &s->queue)
                      : AudioQueueNewOutput(&fmt, ca_play_callback, s.get(), nullptr, nullptr, 0, &s->queue);
    if (st != noErr || !s->queue) {
        fprintf(stderr, "[sound] CoreAudio open %s failed: %d\n", recording ? "input" : "output",
                static_cast<int>(st));
        return nullptr;
    }

    // Recover automatically if macOS stops the queue on default device/headphone route changes.
    AudioQueueAddPropertyListener(s->queue, kAudioQueueProperty_IsRunning, ca_property_listener, s.get());

    const UInt32 buf_bytes = kPeriod * fmt.mBytesPerFrame;
    for (uint32_t i = 0; i < CoreAudioDevice::kNumBufs; ++i) {
        st = AudioQueueAllocateBuffer(s->queue, buf_bytes, &s->bufs[i]);
        if (st != noErr || !s->bufs[i]) return nullptr;
        if (!recording) {
            mix(static_cast<Frame*>(s->bufs[i]->mAudioData), kPeriod);
            s->bufs[i]->mAudioDataByteSize = buf_bytes;
        }
        st = AudioQueueEnqueueBuffer(s->queue, s->bufs[i], 0, nullptr);
        if (st != noErr) return nullptr;
    }

    st = AudioQueueStart(s->queue, nullptr);
    if (st != noErr) {
        fprintf(stderr, "[sound] CoreAudio start %s failed: %d\n", recording ? "input" : "output",
                static_cast<int>(st));
        return nullptr;
    }

    if (!recording) {
        g_shared->latency = kPeriod * CoreAudioDevice::kNumBufs;
        ticked();
    }
    return s;
#else
#if defined(PNT_USE_PIPEWIRE)
    if (!backend || strcmp(backend, "pipewire") == 0) {
        if (auto s = open_pipewire(recording)) return s;
    }
#endif
#if defined(PNT_USE_ALSA)
    if (!backend || strcmp(backend, "alsa") == 0) {
        if (auto s = open_alsa(recording)) return s;
    }
#endif
    return nullptr;
#endif
}

#endif  // !PNT_SOUND_EXTERNAL_DEVICE

int sound_main() {
    void* map = mmap(nullptr, kSize, PROT_READ | PROT_WRITE, MAP_SHARED, 3, 0);
    if (map == MAP_FAILED) return 1;
    g_shared = static_cast<Shared*>(map);
    const char* file = getenv("POCKETNT_SOUND");
    if (file && (!*file || strcmp(file, "1") == 0 || strcmp(file, "0") == 0)) file = nullptr;
    Wav wav(file);
    g_shared->latency = 0;
    g_shared->wanted = 0;
    g_shared->alive = 1;
    std::unique_ptr<Device> out, in;
    uint64_t last_out = now_ns(), last_in = 0, last_look = 0, clock_at = now_ns(), retry_out = 0, retry_in = 0;
    for (;;) {
        uint32_t seen = g_shared->wake;
        uint64_t now = now_ns();
        bool plays = false, records = false, loopbacks = false;
        for (Stream& s : g_shared->streams) {
            uint32_t pid = s.pid;
            if (!pid) continue;
            if (now - last_look > 1000000000ull && kill(static_cast<pid_t>(pid), 0) != 0 && errno == ESRCH) {
                s.running = 0;
                s.pid.compare_exchange_strong(pid, 0);
                continue;
            }
            if (s.running) {
                if (s.recording == 0) plays = true;
                else if (s.recording == 1) records = true;
                else if (s.recording == 2) loopbacks = true;
            }
        }
        if (now - last_look > 1000000000ull) last_look = now;
        if (plays) last_out = now;
        if (records) last_in = now;
        if (g_failed.exchange(false)) out.reset(), in.reset();
        // The system's audio sleeps when nothing has played for some seconds.
        if (out && now - last_out > 3000000000ull) out.reset();
        if (in && now - last_in > 3000000000ull) {
            in.reset();
            for (auto& p : g_shared->level[1].peak) p = 0;
        }
        if (!file && plays && !out && now >= retry_out && !(out = open_device(false))) retry_out = now + 2000000000ull;
        if (!file && records && !in && now >= retry_in && !(in = open_device(true))) retry_in = now + 2000000000ull;
        if (!plays && !records && !loopbacks && now - std::max(last_out, last_in) > 10000000000ull) {
            wav.header();
            g_shared->alive = 0;
            // Something may have started just now, and found this process alive.
            bool runs = false;
            for (Stream& s : g_shared->streams) runs |= s.pid && s.running;
            if (!runs) return 0;
            g_shared->alive = 1;
        }
        // Without a device the time still passes, for whoever plays or records.
        bool pace_out = plays && !out, pace_in = records && !in;
        if (pace_out || pace_in) {
            if (now > clock_at + 200000000ull) clock_at = now;
            while (clock_at <= now) {
                clock_at += uint64_t(kPeriod) * 1000000000 / kRate;
                Frame period[kPeriod];
                if (pace_out) mix(period, kPeriod), wav.add(period, kPeriod);
                if (pace_in) record(nullptr, kPeriod);
                ticked();
            }
            if (file) wav.header();
            timespec ts{0, static_cast<long>(clock_at - now_ns() < 20000000 ? clock_at - now_ns() : 1000000)};
            futex_wait(g_shared->wake, seen, &ts);
            continue;
        }
        timespec ts{0, 250000000};
        futex_wait(g_shared->wake, seen, &ts);
    }
}

#if !defined(PNT_SOUND_EXTERNAL_MAIN)
int main() { return sound_main(); }
#endif
