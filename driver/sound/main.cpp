// The process that handles host audio (Android AAudio, or Linux PipeWire/ALSA). It mixes what
// the session's programs play into one stream and hands the microphone to those that record.
// The kernel starts it when a stream starts to run (kernel/src/win32k/host.cpp), with the
// session's sound memory as descriptor 3; when nothing has run for a while it ends by itself.
//
// POCKETNT_SOUND=file.wav writes what would be heard into a file instead, at the same speed.
#if defined(__ANDROID__)
#include <aaudio/AAudio.h>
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
#include <linux/futex.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <bit>

#include "../common/sound.hpp"

namespace {

using namespace sound;

Shared* g_shared;
std::atomic<bool> g_failed{false};  // a stream broke off: open it anew

long futex(std::atomic<uint32_t>& w, int op, uint32_t val, const timespec* ts = nullptr) {
    return syscall(SYS_futex, reinterpret_cast<uint32_t*>(&w), op, val, ts, nullptr, 0);
}

void ticked() {
    g_shared->tick.fetch_add(1);
    futex(g_shared->tick, FUTEX_WAKE, 0x7FFFFFFF);
}

void notify_failed() {
    g_failed = true;
    g_shared->wake.fetch_add(1);
    futex(g_shared->wake, FUTEX_WAKE, 1);
}

float value(const std::atomic<uint32_t>& bits) { return std::bit_cast<float>(bits.load(std::memory_order_relaxed)); }

// The next `n` frames of everything that plays.
void mix(Frame* out, uint32_t n) {
    memset(out, 0, n * sizeof(Frame));
    for (uint32_t i = 0; i < kStreams; ++i) {
        Stream& s = g_shared->streams[i];
        if (!s.pid || !s.running || s.recording) continue;
        uint64_t at = s.read, there = s.written;
        uint32_t k = there > at ? static_cast<uint32_t>(std::min<uint64_t>(n, there - at)) : 0;
        const Frame* ring = sound::ring(g_shared, i);
        float left = value(s.gain[0]), right = value(s.gain[1]), peak[2] = {};
        for (uint32_t j = 0; j < k; ++j) {
            const Frame& f = ring[(at + j) % kRingFrames];
            peak[0] = std::max(peak[0], fabsf(f.left));
            peak[1] = std::max(peak[1], fabsf(f.right));
            out[j].left += f.left * left;
            out[j].right += f.right * right;
        }
        for (int c = 0; c < 2; ++c) s.peak[c] = std::bit_cast<uint32_t>(peak[c]);
        s.read.compare_exchange_strong(at, at + k);  // not if it was reset meanwhile
    }
    float gain = g_shared->mute ? 0 : value(g_shared->gain), peak[2] = {};
    for (uint32_t j = 0; j < n; ++j) {
        out[j].left = std::clamp(out[j].left * gain, -1.0f, 1.0f);
        out[j].right = std::clamp(out[j].right * gain, -1.0f, 1.0f);
        peak[0] = std::max(peak[0], fabsf(out[j].left));
        peak[1] = std::max(peak[1], fabsf(out[j].right));
    }
    for (int c = 0; c < 2; ++c) g_shared->peak[c] = std::bit_cast<uint32_t>(peak[c]);
}

// `n` recorded frames for everybody who records; null: silence.
void record(const float* mono, uint32_t n) {
    for (uint32_t i = 0; i < kStreams; ++i) {
        Stream& s = g_shared->streams[i];
        if (!s.pid || !s.running || !s.recording) continue;
        uint64_t at = s.written;
        Frame* ring = sound::ring(g_shared, i);
        float gain = value(s.gain[0]), peak = 0;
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

#if defined(__ANDROID__)

struct AudioStream {
    AAudioStream* s = nullptr;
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

void error_callback(AAudioStream*, void*, aaudio_result_t) {  // headphones came or went
    notify_failed();
}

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
        AAudioStream_setBufferSizeInFrames(s, std::max(AAudioStream_getFramesPerBurst(s) * 2, static_cast<int32_t>(kPeriod * 2)));
        g_shared->latency = AAudioStream_getBufferSizeInFrames(s) + kPeriod;
    }
    return s;
}

AudioStream* open_stream(bool recording) {
    AAudioStream* raw = try_stream(recording, true);
    if (!raw) raw = try_stream(recording, false);
    if (!raw) return nullptr;
    return new AudioStream{raw};
}

void close_stream(AudioStream*& s) {
    if (!s) return;
    AAudioStream_requestStop(s->s);
    AAudioStream_close(s->s);
    delete s;
    s = nullptr;
}

#else  // Linux: PipeWire with ALSA fallback

struct AudioStream {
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
};

#if defined(PNT_USE_PIPEWIRE)

void pw_on_state_changed(void* userdata, pw_stream_state /*old*/, pw_stream_state state, const char* err) {
    auto* s = static_cast<AudioStream*>(userdata);
    if (state == PW_STREAM_STATE_STREAMING || state == PW_STREAM_STATE_PAUSED) {
        s->pw_ready.store(true, std::memory_order_release);
        pw_thread_loop_signal(s->pw_loop, false);
    } else if (state == PW_STREAM_STATE_ERROR) {
        fprintf(stderr, "[sound] pipewire %s error: %s\n", s->recording ? "capture" : "playback", err ? err : "unknown");
        s->pw_error.store(true, std::memory_order_release);
        pw_thread_loop_signal(s->pw_loop, false);
        notify_failed();
    }
}

void pw_on_process(void* userdata) {
    auto* s = static_cast<AudioStream*>(userdata);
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
        uint32_t n = b->requested ? static_cast<uint32_t>(b->requested) : kPeriod;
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

AudioStream* open_pipewire(bool recording) {
    static bool pw_inited = false;
    if (!pw_inited) {
        pw_init(nullptr, nullptr);
        pw_inited = true;
    }
    auto* s = new AudioStream{};
    s->recording = recording;
    s->pw_loop = pw_thread_loop_new(recording ? "pntsound-in" : "pntsound-out", nullptr);
    if (!s->pw_loop) {
        delete s;
        return nullptr;
    }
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
        props, &kPwEvents, s);
    if (!s->pw) {
        pw_thread_loop_destroy(s->pw_loop);
        delete s;
        return nullptr;
    }
    uint8_t param_buf[1024];
    spa_pod_builder b = SPA_POD_BUILDER_INIT(param_buf, sizeof param_buf);
    spa_audio_info_raw info{};
    info.format = SPA_AUDIO_FORMAT_F32_LE;
    info.channels = recording ? 1 : 2;
    info.rate = kRate;
    const spa_pod* params[1] = {spa_format_audio_raw_build(&b, SPA_PARAM_EnumFormat, &info)};

    if (pw_thread_loop_start(s->pw_loop) < 0) {
        pw_stream_destroy(s->pw);
        pw_thread_loop_destroy(s->pw_loop);
        delete s;
        return nullptr;
    }
    pw_thread_loop_lock(s->pw_loop);
    int r = pw_stream_connect(
        s->pw,
        recording ? PW_DIRECTION_INPUT : PW_DIRECTION_OUTPUT,
        PW_ID_ANY,
        static_cast<pw_stream_flags>(PW_STREAM_FLAG_AUTOCONNECT | PW_STREAM_FLAG_MAP_BUFFERS | PW_STREAM_FLAG_RT_PROCESS),
        params, 1);
    if (r == 0 && !s->pw_ready.load() && !s->pw_error.load()) {
        // Wait briefly to verify a PipeWire daemon accepted the stream.
        pw_thread_loop_timed_wait(s->pw_loop, 1);
    }
    bool ok = (r == 0) && s->pw_ready.load() && !s->pw_error.load();
    pw_thread_loop_unlock(s->pw_loop);

    if (!ok) {
        pw_thread_loop_stop(s->pw_loop);
        pw_stream_destroy(s->pw);
        pw_thread_loop_destroy(s->pw_loop);
        delete s;
        return nullptr;
    }
    if (!recording) g_shared->latency = kPeriod * 2;
    return s;
}

#endif  // PNT_USE_PIPEWIRE

#if defined(PNT_USE_ALSA)

void alsa_worker(AudioStream* s) {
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
                        notify_failed();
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
                    notify_failed();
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

AudioStream* open_alsa(bool recording) {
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
    auto* s = new AudioStream{};
    s->recording = recording;
    s->alsa = pcm;
    s->alsa_s16 = use_s16;
    s->alsa_period = static_cast<uint32_t>(std::clamp<snd_pcm_uframes_t>(period, 64, 4096));
    if (!recording) g_shared->latency = static_cast<uint32_t>(buffer);
    s->alsa_thread = std::thread(alsa_worker, s);
    return s;
}

#endif  // PNT_USE_ALSA

AudioStream* open_stream(bool recording) {
    const char* backend = getenv("POCKETNT_SOUND_BACKEND");
    if (backend && strcmp(backend, "null") == 0) return nullptr;
#if defined(PNT_USE_PIPEWIRE)
    if (!backend || strcmp(backend, "pipewire") == 0) {
        if (auto* s = open_pipewire(recording)) return s;
    }
#endif
#if defined(PNT_USE_ALSA)
    if (!backend || strcmp(backend, "alsa") == 0) {
        if (auto* s = open_alsa(recording)) return s;
    }
#endif
    return nullptr;
}

void close_stream(AudioStream*& s) {
    if (!s) return;
#if defined(PNT_USE_PIPEWIRE)
    if (s->pw_loop) {
        pw_thread_loop_stop(s->pw_loop);
        if (s->pw) pw_stream_destroy(s->pw);
        pw_thread_loop_destroy(s->pw_loop);
    }
#endif
#if defined(PNT_USE_ALSA)
    if (s->alsa) {
        s->alsa_stop.store(true, std::memory_order_release);
        if (s->alsa_thread.joinable()) s->alsa_thread.join();
        snd_pcm_drop(s->alsa);
        snd_pcm_close(s->alsa);
    }
#endif
    delete s;
    s = nullptr;
}

#endif  // __ANDROID__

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
            uint32_t length;
        } h;
        h.size = 36 + bytes;
        h.length = bytes;
        fseek(f, 0, SEEK_SET);
        fwrite(&h, sizeof h, 1, f);
        fseek(f, 0, SEEK_END);
        fflush(f);
    }
    void add(const Frame* p, uint32_t n) {
        for (uint32_t i = 0; f && i < n; ++i) {
            int16_t v[2] = {static_cast<int16_t>(p[i].left * 32767), static_cast<int16_t>(p[i].right * 32767)};
            bytes += static_cast<uint32_t>(fwrite(v, 1, 4, f));
        }
    }
};

}  // namespace

int main() {
    void* p = mmap(nullptr, kSize, PROT_READ | PROT_WRITE, MAP_SHARED, 3, 0);
    if (p == MAP_FAILED) return 1;
    g_shared = static_cast<Shared*>(p);
    signal(SIGPIPE, SIG_IGN);
    const char* file = getenv("POCKETNT_SOUND");
    Wav wav(file);
    g_shared->latency = 0;
    g_shared->wanted = 0;
    g_shared->alive = 1;
    AudioStream *out = nullptr, *in = nullptr;
    uint64_t last_out = now_ns(), last_in = 0, last_look = 0, clock_at = now_ns(), retry_out = 0, retry_in = 0;
    for (;;) {
        uint32_t seen = g_shared->wake;
        uint64_t now = now_ns();
        bool plays = false, records = false;
        for (Stream& s : g_shared->streams) {
            uint32_t pid = s.pid;
            if (!pid) continue;
            if (now - last_look > 1000000000ull && kill(static_cast<pid_t>(pid), 0) != 0 && errno == ESRCH) {
                s.running = 0;
                s.pid.compare_exchange_strong(pid, 0);
                continue;
            }
            if (s.running) (s.recording ? records : plays) = true;
        }
        if (now - last_look > 1000000000ull) last_look = now;
        if (plays) last_out = now;
        if (records) last_in = now;
        if (g_failed.exchange(false)) close_stream(out), close_stream(in);
        // Host audio sleeps when nothing has played for some seconds.
        if (out && now - last_out > 3000000000ull) close_stream(out);
        if (in && now - last_in > 3000000000ull) close_stream(in);
        if (!file && plays && !out && now >= retry_out && !(out = open_stream(false))) retry_out = now + 2000000000ull;
        if (!file && records && !in && now >= retry_in && !(in = open_stream(true))) retry_in = now + 2000000000ull;
        if (!plays && !records && now - std::max(last_out, last_in) > 10000000000ull) {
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
            uint64_t rem = clock_at > now_ns() ? clock_at - now_ns() : 0;
            timespec ts{0, static_cast<long>(rem < 20000000 ? rem : 1000000)};
            futex(g_shared->wake, FUTEX_WAIT, seen, &ts);
            continue;
        }
        timespec ts{0, 250000000};
        futex(g_shared->wake, FUTEX_WAIT, seen, &ts);
    }
}
