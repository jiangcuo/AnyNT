// Data that win32k shares with user32: SHAREDINFO and what it points at.
#include <cstring>
#include <mutex>

#include "../boot.hpp"
#include "../log.hpp"
#include "../nls.hpp"
#include "../syscall.hpp"
#include "../vm.hpp"
#include "gdi.hpp"
#include "keyboard.hpp"
#include "window.hpp"

namespace pn::win32k {

namespace {

// The byte tables between the ANSI and OEM code pages; single bytes of a double-byte code
// page that are lead bytes map to themselves.
void fill_code_page_tables(u64 psi) {
    for (int b = 0; b < 256; ++b) {
        std::string one(1, static_cast<char>(b));
        auto convert = [&](u32 from, u32 to) -> u8 {
            if (from == to) return static_cast<u8>(b);
            std::u16string w = cp_to_utf16(from, one);
            if (w.size() != 1) return static_cast<u8>(b);
            std::string out = cp_from_utf16(to, w);
            return out.size() == 1 ? static_cast<u8>(out[0]) : '?';
        };
        gp<u8>(psi + srv::cAnsiToOem)[b] = convert(g_config.acp, g_config.oemcp);
        gp<u8>(psi + srv::cOemToAnsi)[b] = convert(g_config.oemcp, g_config.acp);
    }
}

constexpr u32 kMaxHandles = 0x8000;
constexpr u64 kDispInfoSize = 0x1000;

struct Shared {
    u64 server_info = 0;
    u64 handles = 0;
    u64 disp_info = 0;
    u64 desk = 0;  // DESKTOPINFO
    u64 desk_plain = 0;  // the same without composition, see show_composition
    u32 next_handle = 1;  // index 0 is never used: a null handle
    svector<u32> free_handles;
    u64 monitor = 0;  // the one monitor's handle
    Shared() {
        server_info = shm_alloc(srv::Size);
        disp_info = shm_alloc(kDispInfoSize);
        handles = shm_alloc(u64(kMaxHandles) * he::Size);
        desk = shm_alloc(di::Size);
        *gp<u64>(desk + di::pvDesktopBase) = g_session_base;
        *gp<u32>(desk + di::flags) = 1;
        desk_plain = shm_alloc(di::Size);
        std::memcpy(gp<void>(desk_plain), gp<void>(desk), di::Size);
        *gp<u32>(desk_plain + di::flags) = 0;
        *gp<u64>(server_info + srv::cHandleEntries) = 1;
        // No thread's copies are ever filled, so these make user32 ask every time.
        for (u64 at : {srv::dwKeyCache, srv::dwAsyncKeyCache, srv::cCaptures}) *gp<u32>(server_info + at) = 1;
        *gp<u32>(server_info + srv::dwLastInput) = tick_count();  // who starts Windows is there
        fill_code_page_tables(server_info);
        fill_server_metrics(server_info);
        fill_message_box_strings(server_info);
    }
};

Shared& shared() { return shared_state<Shared>(SLOT_SHARED); }

}  // namespace

u64 server_info() { return shared().server_info; }
u64 desktop_info(bool composited) { return composited ? shared().desk : shared().desk_plain; }
u64 heap_base() { return g_session_base; }

namespace {
std::atomic<u64> g_wow_session_base{0};
std::mutex g_wow_session_mu;

void ensure_wow_session_alias() {
    if (!g_wow || g_session_base < 0x100000000ull || g_wow_session_base.load(std::memory_order_acquire)) return;
    std::lock_guard lk(g_wow_session_mu);
    if (g_wow_session_base.load(std::memory_order_relaxed)) return;
    static constexpr u64 kCandidates[] = {0xC0000000ull, 0xB0000000ull, 0xA0000000ull, 0x90000000ull};
    for (u64 cand : kCandidates) {
        u64 base = cand;
        if (nt_success(AddressSpace::get().map_view(base, kSessionSize, MEM_MAPPED, PAGE_READWRITE, kSessionFd, 0, true, nullptr))) {
            g_wow_session_base.store(base, std::memory_order_release);
            PN_INFO("[win32k] WOW64 low-VA session alias at 0x%llx (delta=0x%llx)",
                    (unsigned long long)base, (unsigned long long)(base - g_session_base));
            return;
        }
    }
    fatal("win32k: cannot map WOW64 low-VA session alias");
}
}  // namespace

u64 session_delta() {
    if (!g_wow || g_session_base < 0x100000000ull) return 0;
    ensure_wow_session_alias();
    return g_wow_session_base.load(std::memory_order_acquire) - g_session_base;
}

u64 session_user_va(u64 p) {
    if (!p || !in_session(p)) return p;
    return p + session_delta();
}

u64 session_kernel_va(u64 p) {
    if (!p || !g_wow || g_session_base < 0x100000000ull) return p;
    const u64 wb = g_wow_session_base.load(std::memory_order_acquire);
    if (wb && p >= wb && p < wb + kSessionSize) return p - (wb - g_session_base);
    return p;
}

// The desktop heap is the session's memory as a whole: user32 can read all of it in place.
u64 heap_alloc(u64 size) { return shm_alloc(size); }
void heap_free(u64 p) { shm_free(p); }

namespace {
struct WowSlab {
    static constexpr u64 kClasses[4] = {64, 256, 1024, 4096};
    static constexpr u32 kMagic = 0x574F5733u;
    struct Hdr {
        u32 magic;
        u32 cls;
        u64 size;
    };
    static_assert(sizeof(Hdr) == 16);
    std::mutex mu;
    std::vector<u64> free_list[4];

    u64 alloc(u64 size) {
        if (!size) size = 1;
        const u64 need = align_up(size, 16);
        u32 cls = 0xFFFFFFFFu;
        for (u32 i = 0; i < 4; ++i) {
            if (need + sizeof(Hdr) <= kClasses[i]) {
                cls = i;
                break;
            }
        }
        if (cls == 0xFFFFFFFFu) {
            u64 base = 0, total = align_up(need + sizeof(Hdr), kPage);
            VmPlacement low;
            low.zero_bits = 0x7FFFFFFF;
            if (!nt_success(AddressSpace::get().allocate(base, total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, low)))
                fatal("win32k: wow_alloc out of low memory (%llu)", (unsigned long long)total);
            auto* h = gp<Hdr>(base);
            h->magic = kMagic;
            h->cls = cls;
            h->size = total;
            return base + sizeof(Hdr);
        }
        std::lock_guard lk(mu);
        if (free_list[cls].empty()) {
            u64 base = 0, chunk = 64 * 1024;
            VmPlacement low;
            low.zero_bits = 0x7FFFFFFF;
            if (!nt_success(AddressSpace::get().allocate(base, chunk, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, low)))
                fatal("win32k: wow_alloc slab out of low memory");
            const u64 stride = kClasses[cls];
            for (u64 off = 0; off + stride <= chunk; off += stride) {
                auto* h = gp<Hdr>(base + off);
                h->magic = kMagic;
                h->cls = cls;
                h->size = stride;
                free_list[cls].push_back(base + off + sizeof(Hdr));
            }
        }
        const u64 p = free_list[cls].back();
        free_list[cls].pop_back();
        std::memset(gp<void>(p), 0, size);
        return p;
    }

    void free(u64 p) {
        if (!p || p < sizeof(Hdr)) return;
        auto* h = gp<Hdr>(p - sizeof(Hdr));
        if (h->magic != kMagic) return;
        const u32 cls = h->cls;
        if (cls == 0xFFFFFFFFu) {
            u64 base = p - sizeof(Hdr), z = 0;
            AddressSpace::get().free(base, z, MEM_RELEASE);
            return;
        }
        if (cls < 4) {
            std::lock_guard lk(mu);
            free_list[cls].push_back(p);
        }
    }
};

WowSlab& wow_slab() {
    static WowSlab s;
    return s;
}
}  // namespace

u64 wow_alloc(u64 size) {
    if (g_wow && g_session_base >= 0x100000000ull) return wow_slab().alloc(size);
    return heap_alloc(size);
}

void wow_free(u64 p) {
    if (!p) return;
    if (g_wow && g_session_base >= 0x100000000ull && !in_session(p)) {
        wow_slab().free(p);
        return;
    }
    heap_free(p);
}

u64 handle_alloc(u8 type, u64 obj, u32 owner_tid) {
    UserGuard g;
    Shared& s = shared();
    u32 i;
    if (!s.free_handles.empty()) {
        i = s.free_handles.back();
        s.free_handles.pop_back();
    } else {
        if (s.next_handle >= kMaxHandles) fatal("win32k: out of user handles");
        i = s.next_handle++;
        *gp<u64>(s.server_info + srv::cHandleEntries) = s.next_handle;
    }
    u64 e = s.handles + u64(i) * he::Size;
    u16 uniq = static_cast<u16>((*gp<u16>(e + he::wUniq) + 1) & 0x7FFF);
    if (!uniq) uniq = 1;
    *gp<u64>(e + he::phead) = obj;
    *gp<u64>(e + he::pOwner) = owner_tid;
    *gp<u64>(e + he::pDesk) = g_session_base;
    *gp<u8>(e + he::bType) = type;
    *gp<u8>(e + he::bFlags) = 0;
    *gp<u16>(e + he::wUniq) = uniq;
    u64 h = i | (u64(uniq) << 16);
    if (obj) *gp<u64>(obj) = h;
    return h;
}

static u64 entry_of(Shared& s, u64 h) {
    u32 i = h & 0xFFFF;
    if (!i || i >= s.next_handle) return 0;
    u64 e = s.handles + u64(i) * he::Size;
    u16 uniq = (h >> 16) & 0x7FFF;
    if (uniq && uniq != 0x7FFF && uniq != *gp<u16>(e + he::wUniq)) return 0;
    return e;
}

u64 handle_object(u64 h, u8 type) {
    UserGuard g;
    u64 e = entry_of(shared(), h);
    if (!e || *gp<u8>(e + he::bType) != type || (*gp<u8>(e + he::bFlags) & 1)) return 0;
    return *gp<u64>(e + he::phead);
}

// NtUserMapDesktopObject(handle): where the caller sees the object. user32 asks when a thread that has not called win32k yet
// uses a handle: what it asked before then made it a GUI thread, but without this it takes the handle for a wrong one.
NTSYS(NtUserMapDesktopObject) {
    UserGuard g;
    const u64 e = entry_of(shared(), c.arg(0));
    return e && *gp<u8>(e + he::bType) != TYPE_FREE && !(*gp<u8>(e + he::bFlags) & 1)
               ? session_user_va(*gp<u64>(e + he::phead))
               : 0;
}

void handle_free(u64 h) {
    UserGuard g;
    Shared& s = shared();
    u64 e = entry_of(s, h);
    if (!e || *gp<u8>(e + he::bType) == TYPE_FREE) return;
    *gp<u8>(e + he::bType) = TYPE_FREE;
    *gp<u64>(e + he::phead) = 0;
    *gp<u64>(e + he::pOwner) = 0;
    s.free_handles.push_back(h & 0xFFFF);
}

std::vector<u64> handle_objects(u8 type) {
    UserGuard g;
    Shared& s = shared();
    std::vector<u64> out;
    for (u32 i = 1; i < s.next_handle; ++i) {
        u64 e = s.handles + u64(i) * he::Size;
        if (*gp<u8>(e + he::bType) == type) out.push_back(*gp<u64>(e + he::phead));
    }
    return out;
}

// DISPLAYINFO {u32 count; u64 primary@8, first@0x10; RECT screen@0x18}, and its one MONITOR
// {u64 h; u64 next@0x10; u32 flags@0x18; RECT monitor@0x1c, work@0x2c; u16 dpi@0x3c, @0x3e}.
u64 the_monitor() {
    UserGuard g;
    Shared& s = shared();
    if (s.monitor) return s.monitor;
    u64 m = shm_alloc(0x200);
    s.monitor = handle_alloc(TYPE_MONITOR, m, 0);
    *gp<u32>(m + 0x18) = 1;
    for (u64 at : {m + 0x1c, m + 0x2c, s.disp_info + 0x18}) {
        gp<i32>(at)[0] = gp<i32>(at)[1] = 0;
        gp<i32>(at)[2] = screen_w();
        gp<i32>(at)[3] = screen_h();
    }
    *gp<u16>(m + 0x3c) = *gp<u16>(m + 0x3e) = static_cast<u16>(system_dpi());
    *gp<u32>(s.disp_info) = 1;
    *gp<u64>(s.disp_info + 8) = *gp<u64>(s.disp_info + 0x10) = m;
    return s.monitor;
}

void screen_in_monitor() {
    the_monitor();
    Shared& s = shared();
    const u64 m = *gp<u64>(s.disp_info + 8);
    *gp<u16>(m + 0x3c) = *gp<u16>(m + 0x3e) = static_cast<u16>(system_dpi());
    for (u64 at : {m + 0x1c, s.disp_info + 0x18}) *gp<Rect>(at) = Rect{0, 0, screen_w(), screen_h()};
}

Rect& work_area() {
    the_monitor();
    return *gp<Rect>(*gp<u64>(shared().disp_info + 8) + 0x2c);
}

// NtUserGetHDevName(hmonitor, WCHAR[32])
NTSYS(NtUserGetHDevName) {
    static const char16_t name[] = u"\\\\.\\DISPLAY1";
    if (c.arg(0) != the_monitor() || !c.arg(1)) return 0;
    std::memcpy(gp<void>(c.arg(1)), name, sizeof name);
    return 1;
}

NTSTATUS user_connect(u64 info, u32 size) {
    // A process can connect to the user server before its first GUI thread is attached.
    {
        UserGuard g;
        layouts_init();
    }
    gdi_connect();
    the_monitor();
    // USERCONNECT {u32 ulVersion, ulCurrentVersion; SHAREDINFO siClient}
    if (size < 8 + si::Size) {
        PN_INFO("[win32k] user connect: %u bytes of connection information is too little", size);
        return st::INFO_LENGTH_MISMATCH;
    }
    Shared& s = shared();
    std::memset(gp<void>(info), 0, size);
    *gp<u32>(info + 0) = 0x00050000;
    *gp<u32>(info + 4) = 0x00050000;
    u64 sh = info + 8;
    const u64 delta = session_delta();
    *gp<u64>(sh + si::psi) = s.server_info + delta;
    *gp<u64>(sh + si::aheList) = s.handles + delta;
    *gp<u32>(sh + si::HeEntrySize) = he::Size;
    *gp<u64>(sh + si::pDispInfo) = s.disp_info + delta;
    *gp<u64>(sh + si::ulSharedDelta) = delta;
    fill_default_message_maps(sh);
    user32_loaded();
    PN_INFO("[win32k] process connected to the user server");
    return st::SUCCESS;
}

void bind(u64 win32u_base) { bind_syscalls(win32u_base, "win32u.dll"); }

}  // namespace pn::win32k
