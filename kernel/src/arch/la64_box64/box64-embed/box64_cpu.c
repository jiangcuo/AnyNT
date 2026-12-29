#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#include <asm/sigcontext.h>

#include "box64_cpu.h"

#include "os.h"
#include "debug.h"
#include "env.h"
#include "hostext.h"
#include "sysinfo.h"
#include "freq.h"
#include "rbtree.h"
#include "box64context.h"
#include "box64cpu.h"
#include "box64cpu_util.h"
#include "x64emu.h"
#include "emu/x64emu_private.h"
#include "emu/x64run_private.h"
#include "emu/x87emu_private.h"
#include "custommem.h"
#include "dynablock.h"
#include "dynarec/dynablock_private.h"
#include "dynarec/dynarec_arch.h"
#include "dynarec/dynarec_next.h"
#include "dynarec_native.h"
#include "emit_signals.h"
#include "sigtools.h"
#include "x64_signals.h"

/* --------------------------------------------------------------------------
 * Global Box64 state required by core/emu/dynarec/custommem
 * -------------------------------------------------------------------------- */
uintptr_t box64_pagesize = 4096;
uint32_t default_gs = 0x2b;
uint32_t default_fs = 0;

int box64_rdtsc = 0;
uint8_t box64_rdtsc_shift = 0;
int box64_is32bits = 0;
int box64_unittest_mode = 0;
int box64_wine = 1;
int box64_nolibs = 1;
int box64_ymm_split = 0;
int box64_quit = 0;
int box64_exit_code = 0;
int box64_stdout_no_w = 0;
int box64_musl = 0;
int box64_steam = 0;
int box64_steamcmd = 0;
int box64_srt_logger = 0;
int box64_in_fatal_handler = 0;
const char* box64_wine_guest_name = NULL;

FILE* ftrace = NULL;
char* ftrace_name = NULL;
int ftrace_has_pid = 0;

cpu_ext_t cpuext = {0};
sysinfo_t box64_sysinfo = {0};

static box64context_t g_context_storage;
box64context_t* my_context = &g_context_storage;

/* --------------------------------------------------------------------------
 * Per-thread embedded wrapper (x64emu_t MUST be at offset 0!)
 * -------------------------------------------------------------------------- */
typedef struct box64_embed_thread_s {
    x64emu_t emu;
    void*    user_data;
    int      in_guest;
    int      run_depth;
    volatile int stop_requested;
    volatile int stop_quit;
    int      user_quit;
    int      host_tid;
} box64_embed_thread_t;

static __thread x64emu_t* t_current_emu = NULL;
static __thread int t_signal_jmpbuf_active = 0;
static __thread sigjmp_buf t_signal_jmpbuf;

static int g_initialized = 0;
static int g_use_dynarec = 0;
static int g_stop_sig = 0;

static box64_syscall_fn g_syscall_fn = NULL;
static box64_fault_fn   g_fault_fn   = NULL;
static box64_stop_fn    g_stop_fn    = NULL;

static pthread_mutex_t g_signal_prot_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_init_mutex = PTHREAD_MUTEX_INITIALIZER;

extern void* current_helper;
extern int fillblock_active;

/* --------------------------------------------------------------------------
 * Thread-local emu accessors used by Box64 internals
 * -------------------------------------------------------------------------- */
void thread_set_emu(x64emu_t* emu) { t_current_emu = emu; }
void thread_forget_emu(void) { t_current_emu = NULL; }
x64emu_t* thread_get_emu_no_create(void) { return t_current_emu; }
x64emu_t* thread_get_emu(void) { return t_current_emu; }
int thread_emu_ready(void) { return t_current_emu != NULL; }

void x64emu_slot_register(x64emu_t* emu) {
    if (emu) emu->slot = -1;
}
void x64emu_slot_unregister(x64emu_t* emu) {
    if (emu) emu->slot = -1;
}

/* --------------------------------------------------------------------------
 * Mutex helpers for Box64 context / signal recovery
 * -------------------------------------------------------------------------- */
int checkUnlockMutex(void* m) {
    if (!m) return 0;
    pthread_mutex_t* mtx = (pthread_mutex_t*)m;
    return (pthread_mutex_unlock(mtx) == 0) ? 1 : 0;
}

void relockMutex(int locks) {
    relockCustommemMutex(locks);
    if (locks & (1 << 7))  pthread_mutex_trylock(&my_context->mutex_trace);
    if (locks & (1 << 8))  pthread_mutex_trylock(&my_context->mutex_dyndump);
    if (locks & (1 << 9))  pthread_mutex_trylock(&my_context->mutex_tls);
    if (locks & (1 << 10)) pthread_mutex_trylock(&my_context->mutex_thread);
    if (locks & (1 << 11)) pthread_mutex_trylock(&my_context->mutex_bridge);
}

static void init_context_mutexes(box64context_t* ctx) {
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK);
    pthread_mutex_init(&ctx->mutex_trace, &attr);
    pthread_mutex_init(&ctx->mutex_tls, &attr);
    pthread_mutex_init(&ctx->mutex_thread, &attr);
    pthread_mutex_init(&ctx->mutex_bridge, &attr);
    pthread_mutex_init(&ctx->mutex_dyndump, &attr);
    pthread_mutexattr_destroy(&attr);
    pthread_mutex_init(&ctx->mutex_lock, NULL);
}

/* --------------------------------------------------------------------------
 * Signal number conversion helpers (Linux LA64 == standard x64 for core sigs)
 * -------------------------------------------------------------------------- */

/* --------------------------------------------------------------------------
 * Syscall dispatch from BOTH interpreter (x64run0f.c) and LA64 DynaRec
 * -------------------------------------------------------------------------- */
void EmuX64Syscall(void* emu_ptr) {
    x64emu_t* emu = (x64emu_t*)emu_ptr;
    box64_embed_thread_t* t = (box64_embed_thread_t*)emu;
    CHECK_FLAGS(emu);
    int prev_in_guest = t->in_guest;
    t->in_guest = 0;
    if (g_syscall_fn) {
        g_syscall_fn(emu, t->user_data);
    }
    t->in_guest = prev_in_guest;
    RESET_FLAGS(emu);
}

void EmuX64Syscall_linux(void* emu_ptr) {
    EmuX64Syscall(emu_ptr);
}

void EmuX86Syscall(void* emu_ptr) {
    EmuX64Syscall(emu_ptr);
}

/* --------------------------------------------------------------------------
 * Software trap / exception dispatch (EmitSignal, EmitDiv0, EmitInterruption, INT3)
 * -------------------------------------------------------------------------- */
static void dispatch_soft_fault(x64emu_t* emu, int sig, int si_code, int si_errno, void* addr) {
    box64_embed_thread_t* t = (box64_embed_thread_t*)emu;
    CHECK_FLAGS(emu);

    siginfo_t info;
    memset(&info, 0, sizeof(info));
    info.si_signo = sig;
    info.si_code  = si_code;
    info.si_errno = si_errno;
    info.si_addr  = addr;

    uint64_t saved_rip = emu->ip.q[0];
    uint64_t saved_rsp = emu->regs[_SP].q[0];
    int saved_quit = emu->quit;

    int prev_in_guest = t->in_guest;
    int res = BOX64_FAULT_UNHANDLED;
    if (g_fault_fn) {
        res = g_fault_fn(emu, sig, &info, NULL, (uint64_t)(uintptr_t)addr, t->user_data);
    }
    t->in_guest = prev_in_guest;

    int mutated = (emu->ip.q[0] != saved_rip) ||
                  (emu->regs[_SP].q[0] != saved_rsp) ||
                  (emu->quit != saved_quit);

    if (res == BOX64_FAULT_REDIRECT || (res == BOX64_FAULT_RETRY && mutated)) {
        RESET_FLAGS(emu);
        if (emu->jmpbuf) {
            siglongjmp(emu->jmpbuf, 3);
        }
        return;
    }
    if (res == BOX64_FAULT_RETRY) {
        return;
    }

    fprintf(stderr, "[box64_cpu] Unhandled software fault sig=%d code=0x%x errno=0x%x addr=%p rip=0x%lx\n",
            sig, si_code, si_errno, addr, (unsigned long)emu->ip.q[0]);
    signal(sig, SIG_DFL);
    raise(sig);
    _exit(128 + sig);
}

void EmitSignal(x64emu_t* emu, int sig, void* addr, int code) {
    int linux_sig = signal_from_x64(sig);
    int si_errno = (linux_sig == SIGSEGV) ? 0x1234 : 0;
    int si_code = code;
    if (linux_sig == SIGSEGV && code == 0xbad0) {
        si_errno = 0xbad0;
        si_code = 0;
    } else if (linux_sig == SIGSEGV && code == 0xecec) {
        si_errno = 0xecec;
        si_code = SEGV_ACCERR;
    } else if (linux_sig == SIGSEGV && code == 0xb09d) {
        si_errno = 0xb09d;
        si_code = 0;
    }
    dispatch_soft_fault(emu, linux_sig, si_code, si_errno, addr);
}

void EmitInterruption(x64emu_t* emu, int num, void* addr) {
    dispatch_soft_fault(emu, SIGSEGV, num, BOX64_FAULT_INT_ERRNO, addr);
}

void EmitWineInt(x64emu_t* emu, int num, void* addr) {
    dispatch_soft_fault(emu, SIGSEGV, num, BOX64_FAULT_INT_ERRNO, addr);
}

void EmitDiv0(x64emu_t* emu, void* addr, int code) {
    dispatch_soft_fault(emu, SIGFPE, code ? code : FPE_INTDIV, 0, addr);
}

void EmuInt3(void* emu_ptr, void* addr_ptr) {
    x64emu_t* emu = (x64emu_t*)emu_ptr;
    void* rip_addr = addr_ptr ? (void*)(*(uintptr_t*)addr_ptr) : (void*)R_RIP;
    dispatch_soft_fault(emu, SIGTRAP, TRAP_BRKPT, 0, rip_addr);
}

void CheckExec(x64emu_t* emu, uintptr_t addr) {
    if (box64_pagesize != 4096) return;
    while (1) {
        uint32_t prot = getProtection(addr);
        if ((prot & (PROT_EXEC | PROT_READ)) == (PROT_EXEC | PROT_READ))
            break;
        R_RIP = addr;
        EmitSignal(emu, SIGSEGV, (void*)addr, 0xecec);
        if (emu->quit) break;
    }
}

/* --------------------------------------------------------------------------
 * Host hardware signal handler (SMC write-protect + callret + LA64+LBT fault recovery)
 * -------------------------------------------------------------------------- */
static void embed_signal_handler_impl(int sig, siginfo_t* info, void* ucntx) {
    if (t_signal_jmpbuf_active) {
        t_signal_jmpbuf_active = 0;
        siglongjmp(t_signal_jmpbuf, 1);
    }

    ucontext_t* p = (ucontext_t*)ucntx;
    void* pc = p ? (void*)p->uc_mcontext.__pc : NULL;
    void* addr = info ? info->si_addr : NULL;
    x64emu_t* emu = t_current_emu;

    /* 0a. Async stop signal: only wakes blocking host syscalls (EINTR);
     * guest DynaRec & Interpreter stop cleanly at exact x64 instruction boundaries
     * via emu->suspend_doorbell (never interrupting mid-instruction or synthetic helpers). */
    if (sig == g_stop_sig) {
        return;
    }

    /* 0b. Synchronous LA64 DynaRec suspend_doorbell safepoint trap: BRK(0x42) == 0x002a0042 */
    if (sig == SIGTRAP && pc && (*(uint32_t*)pc == 0x002a0042U)) {
        dynablock_t* db = FindDynablockFromNativeAddress(pc);
        if (db && db->isize > 0) {
            uintptr_t x64pc = getX64Address(db, (uintptr_t)pc);
            if (x64pc) {
                if (CONTEXT_REG(p, xEmu) > 0x10000)
                    emu = (x64emu_t*)CONTEXT_REG(p, xEmu);
                if (emu) {
                    copyUCTXreg2Emu(emu, p, db, x64pc);
                    if (db->arch_size)
                        ARCH_ADJUST(db, emu, p, x64pc);
                    CHECK_FLAGS(emu);
                    dynablock_leave_runtime(db);
                    copyEmu2USignalCTXreg(p, emu, native_epilog);
                    return;
                }
            }
        }
    }

    dynablock_t* db = NULL;
    int db_searched = 0;
    uintptr_t x64pc = emu ? R_RIP : 0;

    /* 1. SIGBUS unaligned special cases */
    if (sig == SIGBUS && addr != pc) {
        db = FindDynablockFromNativeAddress(pc);
        if (db) x64pc = getX64Address(db, (uintptr_t)pc);
        db_searched = 1;
        if (sigbus_specialcases(info, ucntx, pc, NULL, db, x64pc, emu ? (emu->segs[_CS] == 0x23) : 0)) {
            return;
        }
    }

    /* 2. SIGILL callret check (Box64 internal self-loop / ret validity trap) */
    #ifdef ARCH_NOP
    if (sig == SIGILL) {
        if (!db_searched) {
            db = FindDynablockFromNativeAddress(pc);
            if (db) x64pc = getX64Address(db, (uintptr_t)pc);
            db_searched = 1;
        }
        if (db && db->callret_size) {
            int is_callrets = 0;
            int type_callret = 0;
            for (int i = 0; i < db->callret_size && !is_callrets; ++i) {
                if (pc == (db->block + db->callrets[i].offs)) {
                    is_callrets = 1;
                    type_callret = db->callrets[i].type;
                }
            }
            if (is_callrets) {
                if (!type_callret)
                    x64pc = CONTEXT_REG(p, xRIP);
                int is_hotpage = checkInHotPage(x64pc);
                uint32_t hash = (db->gone || is_hotpage) ? 0 : X31_hash_code(db->x64_addr, db->x64_size);
                if (!db->gone && !db->to_delete && (!is_hotpage || db->autocrc) && hash == db->hash) {
                    CONTEXT_PC(p) += 4;
                    if (db->always_test) {
                        protectDB((uintptr_t)db->x64_addr, 1);
                    } else {
                        for (int i = 0; i < db->callret_size; ++i)
                            *(uint32_t*)(db->block + db->callrets[i].offs) = ARCH_NOP;
                        ClearCache(db->block, db->size);
                        protectDBJumpTable((uintptr_t)db->x64_addr, db->x64_size, db->block, db->jmpnext);
                    }
                    return;
                } else {
                    if (CONTEXT_REG(p, xEmu) > 0x10000)
                        emu = (x64emu_t*)CONTEXT_REG(p, xEmu);
                    copyUCTXreg2Emu(emu, p, db, x64pc);
                    if (type_callret && db->arch_size)
                        ARCH_ADJUST(db, emu, p, x64pc);
                    emu->test.clean = 0;
                    dynablock_leave_runtime(db);
                    copyEmu2USignalCTXreg(p, emu, native_epilog);
                    return;
                }
            }
        }
    }
    #endif

    int Locks = unlockMutex();
    uint32_t prot = addr ? getProtection((uintptr_t)addr) : 0;

    /* 3. Segfault during FillBlock64 JIT compilation */
    if ((Locks & is_dyndump_locked) && (sig == SIGSEGV || sig == SIGBUS) && current_helper && fillblock_active) {
        relockMutex(Locks);
        cancelFillBlock();
        /* does not return */
    }

    /* 4. Box64 SMC write-protection handling (PROT_DYNAREC / PROT_DYNAREC_R) */
    if (sig == SIGSEGV && addr && info && info->si_code == SEGV_ACCERR && (prot & PROT_DYNAREC)) {
        pthread_mutex_lock(&g_signal_prot_mutex);
        if (!db_searched) {
            db = FindDynablockFromNativeAddress(pc);
            if (db) x64pc = getX64Address(db, (uintptr_t)pc);
            db_searched = 1;
        }
        CheckHotPage((uintptr_t)addr, prot);
        unprotectDB((uintptr_t)addr, 1, 1);

        int autosmc = 0;
        if (db) {
            autosmc = (addr >= db->x64_addr && addr < (db->x64_addr + db->x64_size))
                || (!BOX64ENV(dynarec_dirty) &&
                    ((uintptr_t)addr & ~(box64_pagesize - 1)) == ((uintptr_t)db->x64_addr & ~(box64_pagesize - 1)) &&
                    !is_addr_autosmc(x64pc));
        }
        int db_need_test = (db && !BOX64ENV(dynarec_dirty)) ? getNeedTest((uintptr_t)db->x64_addr) : 0;
        if (db && (autosmc || db_need_test)) {
            if (CONTEXT_REG(p, xEmu) > 0x10000)
                emu = (x64emu_t*)CONTEXT_REG(p, xEmu);
            copyUCTXreg2Emu(emu, p, db, x64pc);
            if (db->arch_size)
                ARCH_ADJUST(db, emu, p, x64pc);
            if (autosmc) mark_db_autosmc(db, x64pc);
            pthread_mutex_unlock(&g_signal_prot_mutex);
            if (Locks & is_dyndump_locked)
                CancelBlock64(1);
            emu->test.clean = 0;
            dynablock_leave_runtime(db);
            copyEmu2USignalCTXreg(p, emu, native_epilog);
            return;
        }
        if (prot & PROT_WRITE) {
            /* Logically writable page whose write-protection was solely for SMC tracking */
            relockMutex(Locks);
            pthread_mutex_unlock(&g_signal_prot_mutex);
            return;
        }
        pthread_mutex_unlock(&g_signal_prot_mutex);
    } else if (sig == SIGSEGV && addr && info && info->si_code == SEGV_ACCERR && (prot & PROT_DYNAREC_R)) {
        unprotectDB((uintptr_t)addr, 1, 1);
    }

    if (!db_searched) {
        db = pc ? FindDynablockFromNativeAddress(pc) : NULL;
        if (db) x64pc = getX64Address(db, (uintptr_t)pc);
        db_searched = 1;
    }

    relockMutex(Locks);

    /* 5. Real guest fault (or host-on-guest fault): recover exact x64 architectural state */
    if (db && CONTEXT_REG(p, xEmu) > 0x10000) {
        emu = (x64emu_t*)CONTEXT_REG(p, xEmu);
    }
    box64_embed_thread_t* t = (box64_embed_thread_t*)emu;

    if (db && db->isize > 0 && emu) {
        if (x64pc) {
            copyUCTXreg2Emu(emu, p, db, x64pc);
            if (db->arch_size)
                ARCH_ADJUST(db, emu, p, x64pc);
            CHECK_FLAGS(emu);
        }
    } else if (emu && t->in_guest) {
        /* Fault inside interpreter Run(): old_ip is the exact faulting instruction RIP */
        emu->ip.q[0] = emu->old_ip;
        CHECK_FLAGS(emu);
    }

    uint64_t saved_rip = emu ? emu->ip.q[0] : 0;
    uint64_t saved_rsp = emu ? emu->regs[_SP].q[0] : 0;
    int saved_quit = emu ? emu->quit : 0;

    int res = BOX64_FAULT_UNHANDLED;
    if (g_fault_fn) {
        res = g_fault_fn(emu, sig, info, ucntx, (uint64_t)(uintptr_t)addr,
                         t ? t->user_data : NULL);
    }

    int mutated = emu && ((emu->ip.q[0] != saved_rip) ||
                          (emu->regs[_SP].q[0] != saved_rsp) ||
                          (emu->quit != saved_quit));

    if (res == BOX64_FAULT_REDIRECT || (res == BOX64_FAULT_RETRY && mutated)) {
        if (emu) RESET_FLAGS(emu);
        if (db && emu) {
            dynablock_leave_runtime(db);
            copyEmu2USignalCTXreg(p, emu, native_epilog);
            return;
        }
        if (emu && emu->jmpbuf) {
            siglongjmp(emu->jmpbuf, 3);
        }
        return;
    }

    if (res == BOX64_FAULT_RETRY) {
        return;
    }

    /* Unhandled fault -> restore default signal action and re-raise */
    fprintf(stderr, "[box64_cpu] Unhandled hardware signal %d pc=%p addr=%p db=%p x64pc=0x%lx in_guest=%d\n",
            sig, pc, addr, (void*)db, (unsigned long)(emu ? emu->ip.q[0] : 0), t ? t->in_guest : -1);
    signal(sig, SIG_DFL);
    if (info && info->si_code <= 0) {
        sigset_t set;
        sigemptyset(&set);
        sigaddset(&set, sig);
        sigprocmask(SIG_UNBLOCK, &set, NULL);
        raise(sig);
    }
}

static void embed_signal_handler(int sig, siginfo_t* info, void* ucntx) {
    int saved_errno = errno;
    embed_signal_handler_impl(sig, info, ucntx);
    errno = saved_errno;
}

static void install_signal_handlers(void) {
    g_stop_sig = SIGRTMIN + 2;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = embed_signal_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sigemptyset(&sa.sa_mask);

    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS,  &sa, NULL);
    sigaction(SIGILL,  &sa, NULL);
    sigaction(SIGFPE,  &sa, NULL);
    sigaction(SIGTRAP, &sa, NULL);

    /* Stop signal uses normal masking (no SA_NODEFER) */
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigaction(g_stop_sig, &sa, NULL);
}

/* --------------------------------------------------------------------------
 * Public API implementation
 * -------------------------------------------------------------------------- */
int box64_cpu_init(int use_dynarec, int strongmem, int log_level) {
    pthread_mutex_lock(&g_init_mutex);
    if (g_initialized) {
        g_use_dynarec = use_dynarec ? 1 : 0;
        SET_BOX64ENV(dynarec, g_use_dynarec);
        SET_BOX64ENV(dynarec_strongmem, strongmem);
        SET_BOX64ENV(log, log_level);
        pthread_mutex_unlock(&g_init_mutex);
        return 0;
    }

    ftrace = stderr;
    box64_pagesize = (uintptr_t)sysconf(_SC_PAGESIZE);
    if (!box64_pagesize) box64_pagesize = 4096;
    box64_is32bits = 0;
    box64_wine = 1;
    box64_nolibs = 1;
    box64_ymm_split = 0; /* LA64 always uses unified ymm256[i].r.lo / .r.hi */

    LoadEnvVariables();
    SET_BOX64ENV(nobanner, 1);
    SET_BOX64ENV(log, log_level);
    if (!getenv("BOX64_DYNAREC_LOG")) {
        SET_BOX64ENV(dynarec_log, log_level >= 2 ? log_level : 0);
    }
    SET_BOX64ENV(dynarec, use_dynarec ? 1 : 0);
    SET_BOX64ENV(dynarec_strongmem, strongmem);
    SET_BOX64ENV(dynarec_div0, 1);
    if (!getenv("BOX64_DYNAREC_SAFEFLAGS")) SET_BOX64ENV(dynarec_safeflags, 1);

    InitializeSystemInfo();

    int host_ok = DetectHostCpuFeatures();
    if (!host_ok) {
        fprintf(stderr, "[box64_cpu] Warning: DetectHostCpuFeatures() returned 0, disabling DynaRec\n");
        SET_BOX64ENV(dynarec, 0);
        use_dynarec = 0;
    } else if (log_level >= 1) {
        PrintHostCpuFeatures();
    }

    if (!cpuext.lasx) {
        SET_BOX64ENV(avx, 0);
    }

    g_use_dynarec = (use_dynarec && BOX64ENV(dynarec)) ? 1 : 0;

    memset(my_context, 0, sizeof(*my_context));
    init_context_mutexes(my_context);
    my_context->db_sizes = rbtree_init("db_sizes");

    init_custommem_helper(my_context);
    loadProtectionFromMap();
    install_signal_handlers();

    g_initialized = 1;
    pthread_mutex_unlock(&g_init_mutex);
    return 0;
}

int box64_cpu_has_lbt(void) {
    return (int)cpuext.lbt;
}

int box64_cpu_get_dynarec_enabled(void) {
    return g_use_dynarec;
}

void box64_cpu_set_syscall_handler(box64_syscall_fn fn) {
    g_syscall_fn = fn;
}

void box64_cpu_set_fault_handler(box64_fault_fn fn) {
    g_fault_fn = fn;
}

void box64_cpu_set_stop_handler(box64_stop_fn fn) {
    g_stop_fn = fn;
}

void* box64_cpu_create_thread(uint64_t stack_top, uint64_t teb_gs_base, void* user_data) {
    void* raw = NULL;
    if (posix_memalign(&raw, 64, sizeof(box64_embed_thread_t)) != 0 || !raw)
        return NULL;
    memset(raw, 0, sizeof(box64_embed_thread_t));
    box64_embed_thread_t* t = (box64_embed_thread_t*)raw;

    NewX64EmuFromStack(&t->emu, my_context, 0, (uintptr_t)stack_top, 0);
    t->emu.regs[_SP].q[0] = stack_top;
    t->emu.segs[_CS] = 0x33;
    t->emu.segs[_DS] = 0x2b;
    t->emu.segs[_ES] = 0x2b;
    t->emu.segs[_SS] = 0x2b;
    t->emu.segs[_FS] = 0x53;
    t->emu.segs[_GS] = 0x2b;
    t->emu.segs_offs[_FS] = 0;
    t->emu.segs_offs[_GS] = (uintptr_t)teb_gs_base;
    t->emu.eflags.x64 = 0x202;
    t->emu.mxcsr.x32 = 0x1f80;
    t->emu.df = d_none;
    t->user_data = user_data;
    t->host_tid = GetTID();
    t->emu.tid = t->host_tid;
    return &t->emu;
}

void box64_cpu_destroy_thread(void* emu_ptr) {
    if (!emu_ptr) return;
    box64_embed_thread_t* t = (box64_embed_thread_t*)emu_ptr;
    if (t_current_emu == &t->emu) {
        t_current_emu = NULL;
    }
    x64emu_slot_unregister(&t->emu);
    if (t->emu.cleanups) {
        free(t->emu.cleanups);
        t->emu.cleanups = NULL;
    }
    free(t);
}

void box64_cpu_set_gs_base(void* emu_ptr, uint64_t base) {
    if (!emu_ptr) return;
    x64emu_t* emu = (x64emu_t*)emu_ptr;
    emu->segs_offs[_GS] = (uintptr_t)base;
}

uint64_t box64_cpu_get_gs_base(void* emu_ptr) {
    if (!emu_ptr) return 0;
    return (uint64_t)((x64emu_t*)emu_ptr)->segs_offs[_GS];
}

void box64_cpu_set_fs_base(void* emu_ptr, uint64_t base) {
    if (!emu_ptr) return;
    x64emu_t* emu = (x64emu_t*)emu_ptr;
    emu->segs_offs[_FS] = (uintptr_t)base;
}

uint64_t box64_cpu_get_fs_base(void* emu_ptr) {
    if (!emu_ptr) return 0;
    return (uint64_t)((x64emu_t*)emu_ptr)->segs_offs[_FS];
}

void* box64_cpu_get_user_data(void* emu_ptr) {
    if (!emu_ptr) return NULL;
    return ((box64_embed_thread_t*)emu_ptr)->user_data;
}

void box64_cpu_set_user_data(void* emu_ptr, void* user_data) {
    if (!emu_ptr) return;
    ((box64_embed_thread_t*)emu_ptr)->user_data = user_data;
}

void* box64_cpu_current_emu(void) {
    return t_current_emu;
}

int box64_cpu_in_guest(void* emu_ptr) {
    if (!emu_ptr) return 0;
    return ((box64_embed_thread_t*)emu_ptr)->in_guest;
}

void box64_cpu_set_quit(void* emu_ptr, int val) {
    if (!emu_ptr) return;
    box64_embed_thread_t* t = (box64_embed_thread_t*)emu_ptr;
    t->user_quit = val;
    t->emu.quit = val;
}

int box64_cpu_get_quit(void* emu_ptr) {
    if (!emu_ptr) return 0;
    box64_embed_thread_t* t = (box64_embed_thread_t*)emu_ptr;
    return t->user_quit ? t->user_quit : t->emu.quit;
}

int box64_cpu_stop_signal_number(void) {
    return g_stop_sig ? g_stop_sig : (SIGRTMIN + 2);
}

int box64_cpu_request_stop(void* emu_ptr, int host_tid) {
    if (!emu_ptr) return -1;
    box64_embed_thread_t* t = (box64_embed_thread_t*)emu_ptr;
    __atomic_store_n(&t->stop_requested, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&t->emu.suspend_doorbell, 1, __ATOMIC_RELEASE);
    int tid = (host_tid > 0) ? host_tid : t->host_tid;
    if (tid > 0 && g_stop_sig > 0) {
        return (int)syscall(SYS_tgkill, getpid(), tid, g_stop_sig);
    }
    return 0;
}

static inline dynablock_t* fastDBGetBlock_embed(x64emu_t* emu, uintptr_t addr, int is32bits) {
    dynablock_t* ret = getDBnoTest(addr);
    if (ret && ret->is32bits != is32bits)
        ret = NULL;
    if (!ret)
        ret = DBGetBlock(emu, addr, 1, is32bits);
    return ret;
}

int box64_cpu_run(void* emu_ptr) {
    if (!emu_ptr) return -1;
    box64_embed_thread_t* t = (box64_embed_thread_t*)emu_ptr;
    x64emu_t* emu = &t->emu;

    x64emu_t* prev_emu = t_current_emu;
    t_current_emu = emu;
    t->host_tid = GetTID();
    emu->tid = t->host_tid;

    JUMPBUFF jmpbuf[1];
    memset(jmpbuf, 0, sizeof(jmpbuf));
    JUMPBUFF* old_jmpbuf = emu->jmpbuf;
    int old_quit = emu->quit;
    int old_user_quit = t->user_quit;
    int old_in_guest = t->in_guest;

    emu->quit = 0;
    t->user_quit = 0;
    t->run_depth++;

    int skip = 0;

    for (;;) {
        if (__atomic_exchange_n(&t->stop_requested, 0, __ATOMIC_ACQ_REL) ||
            __atomic_load_n(&emu->suspend_doorbell, __ATOMIC_ACQUIRE)) {
            __atomic_store_n(&emu->suspend_doorbell, 0, __ATOMIC_RELEASE);
            t->stop_quit = 0;
            if (!t->user_quit) emu->quit = 0;
            t->in_guest = 0;
            if (g_stop_fn) {
                g_stop_fn(emu, t->user_data);
            }
            if (t->user_quit || emu->quit) break;
            continue;
        }

        if (t->user_quit || emu->quit) break;

        emu->jmpbuf = jmpbuf;
        emu->flags.jmpbuf_ready = 1;
        int jmp = SigSetJmp(emu->jmpbuf, 1);
        if (jmp) {
            t->in_guest = 0;
            skip = (jmp == 3) ? 0 : 1;
            if (t->stop_requested) continue;
            if (t->user_quit || emu->quit) break;
        }

        t->in_guest = 1;
        if (!g_use_dynarec || !BOX64ENV(dynarec)) {
            Run(emu, 0);
        } else {
            int is32bits = (emu->segs[_CS] == 0x23);
            dynablock_t* block = (skip || ACCESS_FLAG(F_TF))
                ? NULL : fastDBGetBlock_embed(emu, R_RIP, is32bits);
            if (!block || !block->block || !block->done || ACCESS_FLAG(F_TF)) {
                skip = 0;
                Run(emu, 1);
            } else {
                void* jblock = ((uintptr_t)R_RIP == (uintptr_t)block->x64_addr) ? block->block : NULL;
                if (!jblock) {
                    skip = 1;
                } else {
                    if (!BOX64ENV(dynarec_df)) {
                        CHECK_FLAGS(emu);
                    }
                    native_prolog(emu, jblock);
                }
            }
        }
        t->in_guest = 0;

        if (t->stop_quit) {
            t->stop_quit = 0;
            if (!t->user_quit) emu->quit = 0;
            continue;
        }
    }

    int ret_quit = t->user_quit ? t->user_quit : emu->quit;
    t->run_depth--;
    emu->jmpbuf = old_jmpbuf;
    emu->quit = old_quit;
    t->user_quit = old_user_quit;
    t->in_guest = old_in_guest;
    t_current_emu = prev_emu;
    return ret_quit;
}

/* --------------------------------------------------------------------------
 * Register & state accessors
 * -------------------------------------------------------------------------- */
void box64_cpu_get_regs(void* emu_ptr, box64_cpu_regs_t* out) {
    if (!emu_ptr || !out) return;
    x64emu_t* emu = (x64emu_t*)emu_ptr;
    CHECK_FLAGS(emu);
    for (int i = 0; i < 16; ++i) {
        out->gpr[i] = emu->regs[i].q[0];
    }
    out->rip    = emu->ip.q[0];
    out->rflags = emu->eflags.x64;
    for (int i = 0; i < 16; ++i) {
        sse_regs_t* x = getXMM(emu, i);
        out->xmm[i].lo = x->q[0];
        out->xmm[i].hi = x->q[1];
    }
    out->mxcsr   = emu->mxcsr.x32;
    out->fp_cw   = emu->cw.x16;
    out->fp_sw   = emu->sw.x16;
    out->fp_tw   = (uint16_t)emu->fpu_tags;
    out->seg_cs  = emu->segs[_CS];
    out->seg_ds  = emu->segs[_DS];
    out->seg_es  = emu->segs[_ES];
    out->seg_fs  = emu->segs[_FS];
    out->seg_gs  = emu->segs[_GS];
    out->seg_ss  = emu->segs[_SS];
    out->_pad    = 0;
    out->fs_base = (uint64_t)emu->segs_offs[_FS];
    out->gs_base = (uint64_t)emu->segs_offs[_GS];
}

void box64_cpu_set_regs(void* emu_ptr, const box64_cpu_regs_t* in) {
    if (!emu_ptr || !in) return;
    x64emu_t* emu = (x64emu_t*)emu_ptr;
    for (int i = 0; i < 16; ++i) {
        emu->regs[i].q[0] = in->gpr[i];
    }
    emu->ip.q[0]     = in->rip;
    emu->eflags.x64  = in->rflags;
    RESET_FLAGS(emu);
    for (int i = 0; i < 16; ++i) {
        sse_regs_t* x = getXMM(emu, i);
        x->q[0] = in->xmm[i].lo;
        x->q[1] = in->xmm[i].hi;
    }
    emu->mxcsr.x32 = in->mxcsr;
    if (in->fp_cw) emu->cw.x16 = in->fp_cw;
    emu->sw.x16 = in->fp_sw;
    if (in->seg_cs) emu->segs[_CS] = in->seg_cs;
    if (in->seg_ds) emu->segs[_DS] = in->seg_ds;
    if (in->seg_es) emu->segs[_ES] = in->seg_es;
    if (in->seg_fs) emu->segs[_FS] = in->seg_fs;
    if (in->seg_gs) emu->segs[_GS] = in->seg_gs;
    if (in->seg_ss) emu->segs[_SS] = in->seg_ss;
    if (in->fs_base) {
        emu->segs_offs[_FS] = (uintptr_t)in->fs_base;
    }
    if (in->gs_base) {
        emu->segs_offs[_GS] = (uintptr_t)in->gs_base;
    }
}

uint64_t box64_cpu_get_reg(void* emu_ptr, int idx) {
    if (!emu_ptr || idx < 0 || idx >= 16) return 0;
    return ((x64emu_t*)emu_ptr)->regs[idx].q[0];
}

void box64_cpu_set_reg(void* emu_ptr, int idx, uint64_t val) {
    if (!emu_ptr || idx < 0 || idx >= 16) return;
    ((x64emu_t*)emu_ptr)->regs[idx].q[0] = val;
}

uint64_t box64_cpu_get_rip(void* emu_ptr) {
    if (!emu_ptr) return 0;
    return ((x64emu_t*)emu_ptr)->ip.q[0];
}

void box64_cpu_set_rip(void* emu_ptr, uint64_t rip) {
    if (!emu_ptr) return;
    ((x64emu_t*)emu_ptr)->ip.q[0] = rip;
}

uint64_t box64_cpu_get_rflags(void* emu_ptr) {
    if (!emu_ptr) return 0;
    x64emu_t* emu = (x64emu_t*)emu_ptr;
    CHECK_FLAGS(emu);
    return emu->eflags.x64;
}

void box64_cpu_set_rflags(void* emu_ptr, uint64_t rflags) {
    if (!emu_ptr) return;
    x64emu_t* emu = (x64emu_t*)emu_ptr;
    emu->eflags.x64 = rflags;
    RESET_FLAGS(emu);
}

uint32_t box64_cpu_get_mxcsr(void* emu_ptr) {
    if (!emu_ptr) return 0x1f80;
    return ((x64emu_t*)emu_ptr)->mxcsr.x32;
}

void box64_cpu_set_mxcsr(void* emu_ptr, uint32_t mxcsr) {
    if (!emu_ptr) return;
    ((x64emu_t*)emu_ptr)->mxcsr.x32 = mxcsr;
}

void box64_cpu_get_xmm(void* emu_ptr, int idx, void* out16) {
    if (!emu_ptr || !out16 || idx < 0 || idx >= 16) return;
    sse_regs_t* x = getXMM((x64emu_t*)emu_ptr, idx);
    memcpy(out16, x, 16);
}

void box64_cpu_set_xmm(void* emu_ptr, int idx, const void* in16) {
    if (!emu_ptr || !in16 || idx < 0 || idx >= 16) return;
    sse_regs_t* x = getXMM((x64emu_t*)emu_ptr, idx);
    memcpy(x, in16, 16);
}

/* --------------------------------------------------------------------------
 * Fault classification helper
 * -------------------------------------------------------------------------- */
int box64_cpu_fault_access_type(void* emu_ptr, int sig, void* siginfo_ptr, void* ucontext_ptr, uint64_t fault_addr) {
    siginfo_t* si = (siginfo_t*)siginfo_ptr;
    if (sig == SIGSEGV && si && si->si_errno == 0xecec) {
        return BOX64_ACCESS_EXEC;
    }
    x64emu_t* emu = (x64emu_t*)emu_ptr;
    if (sig == SIGSEGV && emu && fault_addr == emu->ip.q[0]) {
        uint32_t prot = getProtection((uintptr_t)fault_addr);
        if (!(prot & PROT_EXEC)) {
            return BOX64_ACCESS_EXEC;
        }
    }
    if (ucontext_ptr) {
        ucontext_t* uc = (ucontext_t*)ucontext_ptr;
        uint32_t flags = uc->uc_mcontext.__flags;
        if (flags & SC_ADDRERR_WR) return BOX64_ACCESS_WRITE;
        if (flags & SC_ADDRERR_RD) return BOX64_ACCESS_READ;
        if (emu) {
            int is32 = (emu->segs[_CS] == 0x23);
            if (write_opcode(emu->ip.q[0], uc->uc_mcontext.__pc, is32, ucontext_ptr))
                return BOX64_ACCESS_WRITE;
        }
    }
    return BOX64_ACCESS_READ;
}

/* --------------------------------------------------------------------------
 * Memory & SMC synchronization hooks
 * -------------------------------------------------------------------------- */
void box64_cpu_mem_protect(uint64_t addr, uint64_t size, int prot) {
    if (!size) return;
    uintptr_t start = (uintptr_t)addr & ~(box64_pagesize - 1);
    uintptr_t end = ((uintptr_t)(addr + size) + box64_pagesize - 1) & ~(box64_pagesize - 1);
    size_t len = (size_t)(end - start);
    uint32_t p = (uint32_t)(prot & (PROT_READ | PROT_WRITE | PROT_EXEC));

    /* Keep Box64 memprot + DynaBlocks strictly in sync with host mmap/mprotect */
    if (!(p & PROT_EXEC)) {
        unprotectDB(start, len, 1);
        cleanDBFromAddressRange(start, len, (p == 0) ? 1 : 0);
    } else {
        cleanDBFromAddressRange(start, len, 0);
    }
    setProtection_mmap(start, len, p);
}

void box64_cpu_mem_unmap(uint64_t addr, uint64_t size) {
    if (!size) return;
    uintptr_t start = (uintptr_t)addr & ~(box64_pagesize - 1);
    uintptr_t end = ((uintptr_t)(addr + size) + box64_pagesize - 1) & ~(box64_pagesize - 1);
    size_t len = (size_t)(end - start);

    cleanDBFromAddressRange(start, len, 1);
    freeProtection(start, len);
}

void box64_cpu_invalidate_range(uint64_t addr, uint64_t size) {
    if (!size) return;
    uintptr_t start = (uintptr_t)addr & ~(box64_pagesize - 1);
    uintptr_t end = ((uintptr_t)(addr + size) + box64_pagesize - 1) & ~(box64_pagesize - 1);
    size_t len = (size_t)(end - start);

    unprotectDB(start, len, 1);
    cleanDBFromAddressRange(start, len, 1);
}

void box64_cpu_prepare_host_write(uint64_t addr, uint64_t size) {
    if (!size) return;
    uintptr_t start = (uintptr_t)addr & ~(box64_pagesize - 1);
    uintptr_t end = ((uintptr_t)(addr + size) + box64_pagesize - 1) & ~(box64_pagesize - 1);
    size_t len = (size_t)(end - start);

    unprotectDB(start, len, 1);
}
