#include <dlfcn.h>
#include <errno.h>
#include <sched.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/personality.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "os.h"
#include "debug.h"
#include "box64context.h"
#include "x64emu.h"
#include "emu/x64emu_private.h"
#include "emu/x64run_private.h"

/* --------------------------------------------------------------------------
 * Minimal OS primitives (replacing os_linux.c without ELF/wrapped deps)
 * -------------------------------------------------------------------------- */
int GetTID(void) {
    return (int)syscall(SYS_gettid);
}

int SchedYield(void) {
    return sched_yield();
}

int IsBridgeSignature(char s, char c) {
    (void)s;
    (void)c;
    return 0;
}

int IsNativeCall(uintptr_t addr, int is32bits, uintptr_t* calladdress, uint16_t* retn) {
    (void)addr; (void)is32bits; (void)calladdress; (void)retn;
    return 0;
}

void* EmuFork(void* emu, int forktype) {
    (void)forktype;
    return emu;
}

void* GetSeg43Base(void* emu) {
    return emu ? (void*)((x64emu_t*)emu)->segs_offs[_FS] : NULL;
}

void* GetSegmentBase(void* emu_ptr, uint32_t desc) {
    if (!emu_ptr) return NULL;
    x64emu_t* emu = (x64emu_t*)emu_ptr;
    if (desc == emu->segs[_FS] && desc != emu->segs[_GS])
        return (void*)emu->segs_offs[_FS];
    if (desc == emu->segs[_GS])
        return (void*)emu->segs_offs[_GS];
    return NULL;
}

const char* GetBridgeName(void* p) {
    (void)p;
    return NULL;
}

const char* getBridgeName(void* p) {
    (void)p;
    return NULL;
}

void* GetNativeFnc(uintptr_t fnc) {
    (void)fnc;
    return NULL;
}

const char* GetNativeName(void* p, int lib) {
    static __thread char buf[64];
    (void)lib;
    snprintf(buf, sizeof(buf), "%p", p);
    return buf;
}

void PersonalityAddrLimit32Bit(void) {
    personality(ADDR_LIMIT_32BIT);
}

int IsAddrElfOrFileMapped(uintptr_t addr) {
    (void)addr;
    return 0;
}

void* InternalMmap(void* addr, unsigned long length, int prot, int flags, int fd, ssize_t offset) {
    return (void*)syscall(__NR_mmap, addr, length, prot, flags, fd, offset);
}

int InternalMunmap(void* addr, unsigned long length) {
    return (int)syscall(__NR_munmap, addr, length);
}

extern FILE* ftrace;
void PrintfFtrace(int prefix, const char* fmt, ...) {
    if (!ftrace) ftrace = stderr;
    int fd = fileno(ftrace);
    if (fd < 0) fd = STDERR_FILENO;
    char tmp[4096];
    int off = 0;
    if (prefix) {
        off = snprintf(tmp, sizeof(tmp), "[BOX64] ");
        if (off < 0) off = 0;
    }
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(tmp + off, sizeof(tmp) - (size_t)off, fmt, args);
    va_end(args);
    if (n > 0) {
        size_t total = (size_t)off + (size_t)n;
        if (total >= sizeof(tmp)) total = sizeof(tmp) - 1;
        ssize_t w = write(fd, tmp, total);
        (void)w;
    }
}

void* GetEnv(const char* name) {
    return getenv(name);
}

int FileExist(const char* filename, int flags) {
    struct stat sb;
    if (stat(filename, &sb) == -1) return 0;
    if (flags == -1) return 1;
    if (flags & IS_FILE) {
        if (!S_ISREG(sb.st_mode)) return 0;
    } else if (!S_ISDIR(sb.st_mode)) {
        return 0;
    }
    if ((flags & IS_EXECUTABLE) && !(sb.st_mode & S_IXUSR)) return 0;
    return 1;
}

int MakeDir(const char* folder) {
    int ret = mkdir(folder, S_IRWXU | S_IRWXG | S_IROTH | S_IXOTH);
    return (!ret || errno == EEXIST) ? 1 : 0;
}

size_t FileSize(const char* filename) {
    struct stat sb;
    if (stat(filename, &sb) == -1) return 0;
    if (!S_ISREG(sb.st_mode)) return 0;
    return (size_t)sb.st_size;
}

/* --------------------------------------------------------------------------
 * Minimal stubs for unused ELF / wrapped / librarian / bridge / gdbjit symbols
 * -------------------------------------------------------------------------- */
typedef void (*wrapper_t)(x64emu_t* emu, uintptr_t fnc);

int isSimpleWrapper(wrapper_t fun) { (void)fun; return 0; }
int isRetX87Wrapper(wrapper_t fun) { (void)fun; return 0; }

elfheader_t* FindElfAddress(box64context_t* context, uintptr_t addr) {
    (void)context; (void)addr;
    return NULL;
}

const char* ElfName(elfheader_t* head) {
    (void)head;
    return "(guest)";
}

const char* GetNameOffset(lib_t* maplib, void* offs) {
    (void)maplib; (void)offs;
    return NULL;
}

const char* getAddrFunctionName(uintptr_t addr) {
    (void)addr;
    return "???";
}

int PrintFunctionAddr(uintptr_t nextaddr, const char* text) {
    (void)nextaddr; (void)text;
    return 0;
}

void print_rolling_log(int loglevel) {
    (void)loglevel;
}

void PushExit(x64emu_t* emu) {
    (void)emu;
}

void* GetNativeFncOrFnc(uintptr_t fnc) {
    (void)fnc;
    return NULL;
}

void* GetBaseFnc(uintptr_t fnc) {
    (void)fnc;
    return NULL;
}

uintptr_t FindGlobalSymbol(lib_t* maplib, const char* name, int version, const char* vername, int veropt) {
    (void)maplib; (void)name; (void)version; (void)vername; (void)veropt;
    return 0;
}

int is_addr_wrapped(uintptr_t addr) {
    (void)addr;
    return 0;
}



void AddBridge(bridge_t* bridge, wrapper_t w, void* fnc, int N, const char* name) {
    (void)bridge; (void)w; (void)fnc; (void)N; (void)name;
}

uintptr_t CheckBridged(bridge_t* bridge, void* fnc) {
    (void)bridge; (void)fnc;
    return 0;
}



/* Symbol resolution / PE / Wine / GDBJIT / pathcoll / cleanup stubs */
int GetNeededLibsN(elfheader_t* h) { (void)h; return 0; }
int IsElfHasWeak(elfheader_t* h) { (void)h; return 0; }
void FreeDynablockGdbJIT(void* block) { (void)block; }
void* AddGdbJITBlock(void* db) { (void)db; return NULL; }
void GdbJITBlockReady(void* block) { (void)block; }
void GdbJITBlockCleanup(void* block) { (void)block; }
void GdbJITNewBlock(void* block, uintptr_t x64_addr, uintptr_t native_addr, size_t native_size) {
    (void)block; (void)x64_addr; (void)native_addr; (void)native_size;
}

void* my_prepare_thread(x64emu_t* emu, void* f, void* arg, int stacksize, void** stack) {
    (void)emu; (void)f; (void)arg; (void)stacksize; (void)stack;
    return NULL;
}

void CallCleanup(x64emu_t* emu, void* h) { (void)emu; (void)h; }
void CallAllCleanup(x64emu_t* emu) { (void)emu; }
void CallAllCleanupFun(void* f) { (void)f; }

int isNativeCallInternal(uintptr_t addr, int is32bits, uintptr_t* calladdress, uint16_t* retn) {
    (void)addr; (void)is32bits; (void)calladdress; (void)retn;
    return 0;
}

void* GetElfHeader(box64context_t* ctx, int idx) { (void)ctx; (void)idx; return NULL; }
int GetElfIndex(box64context_t* ctx, elfheader_t* h) { (void)ctx; (void)h; return -1; }
int GetBaseSizeElf(elfheader_t* h) { (void)h; return 0; }
void* GetBaseAddressElf(elfheader_t* h) { (void)h; return NULL; }

const char* DecodeX64Trace(zydis_dec_t* dec, uintptr_t p, int withhex) {
    (void)dec; (void)p; (void)withhex;
    return "???";
}

int get_pe_info(const char* name, void* info) {
    (void)name; (void)info;
    return 0;
}

void check_wine_version(void) {}
void* get_wine_pe_name(uintptr_t addr) { (void)addr; return NULL; }

int IsAddrInHostMap(uintptr_t addr) { (void)addr; return 0; }
void* get_current_elf(uintptr_t addr) { (void)addr; return NULL; }

/* Used by x64emu.c / x64run_private.c / env.c */
void RunFunctionFmt(uintptr_t fnc, const char* fmt, ...) {
    (void)fnc; (void)fmt;
}
uint64_t RunFunction(uintptr_t fnc, int nargs, ...) {
    (void)fnc; (void)nargs;
    return 0;
}

void free_tlsdatasize(void* p);

/* Path / fileutils helpers potentially referenced by env.c / dynacache.c */
int ResolveFileSoft(const char* filename, path_collection_t* paths) {
    (void)filename; (void)paths;
    return 0;
}
char* ResolveFile(const char* filename, path_collection_t* paths) {
    (void)filename; (void)paths;
    return NULL;
}
void ParseList(const char* List, path_collection_t* collection, int folder) {
    (void)List; (void)collection; (void)folder;
}
void FreeCollection(path_collection_t* collection) {
    (void)collection;
}
void AddPath(const char* path, path_collection_t* collection, int folder) {
    (void)path; (void)collection; (void)folder;
}
void PrependPath(const char* path, path_collection_t* collection, int folder) {
    (void)path; (void)collection; (void)folder;
}
void PrependList(path_collection_t* collection, const char* list, int folder) {
    (void)collection; (void)list; (void)folder;
}
void AppendList(path_collection_t* collection, const char* list, int folder) {
    (void)collection; (void)list; (void)folder;
}
void CopyCollection(path_collection_t* to, path_collection_t* from) {
    (void)to; (void)from;
}
int FindInCollection(const char* path, path_collection_t* collection) {
    (void)path; (void)collection;
    return 0;
}
int ExistFile(const char* name, int isfile) {
    return FileExist(name, isfile ? IS_FILE : 0);
}
int LowerCaseEq(const char* a, const char* b) { return strcasecmp(a, b) == 0; }
int is_in_x86_dir(const char* p) { (void)p; return 0; }
char* box_realpath(const char* path, char* resolved) { return realpath(path, resolved); }

/* Misc symbols sometimes referenced by custommem / dynablock / x64run */
void freeCycleLog(box64context_t* ctx) { (void)ctx; }
void initCycleLog(box64context_t* ctx) { (void)ctx; }
void* getBridgeFnc2(void* p) { (void)p; return NULL; }
int IsSignalEnabled(x64emu_t* emu) { (void)emu; return 0; }
void process_deferred_signals(x64emu_t* emu) { (void)emu; }
void cancel_deferred_signal_processing(x64emu_t* emu) { (void)emu; }
void x64_backtrace(x64emu_t* emu) { (void)emu; }
int IsNativeElf(const char* p) { (void)p; return 0; }
int FileIsX64ELF(const char* p) { (void)p; return 0; }
int FileIsX86ELF(const char* p) { (void)p; return 0; }
int FileIsShell(const char* p) { (void)p; return 0; }
int FileIsX64X86ELF(const char* p) { (void)p; return 0; }
const char* GetBox64Dir(void) { return "/tmp"; }
void* GetSymbolStartEnd(void* maplib, const char* name, uintptr_t* start, uintptr_t* end, int ver, const char* vername, int local, int* veropt) {
    (void)maplib; (void)name; (void)start; (void)end; (void)ver; (void)vername; (void)local; (void)veropt;
    return NULL;
}
int GetSymbolStartEndVersioned(void* maplib, const char* name, int ver, const char* vername, int local, uintptr_t* start, uintptr_t* end, int* veropt) {
    (void)maplib; (void)name; (void)ver; (void)vername; (void)local; (void)start; (void)end; (void)veropt;
    return 0;
}
void FreeElfMemory(elfheader_t* h) { (void)h; }
void* GetElfDelta(elfheader_t* h) { (void)h; return NULL; }
int IsAddressInElfSpace(const elfheader_t* h, uintptr_t addr) { (void)h; (void)addr; return 0; }
const char* FindNearestSymbolName(elfheader_t* h, void* p, uintptr_t* start, uint64_t* sz) {
    (void)h; (void)p; (void)start; (void)sz;
    return NULL;
}
void* my_dlopen(x64emu_t* emu, void* filename, int flag) { (void)emu; (void)filename; (void)flag; return NULL; }
void* my_dlsym(x64emu_t* emu, void* handle, void* symbol) { (void)emu; (void)handle; (void)symbol; return NULL; }
int   my_dlclose(x64emu_t* emu, void* handle) { (void)emu; (void)handle; return 0; }
char* my_dlerror(x64emu_t* emu) { (void)emu; return NULL; }

/* Custom TLS / segment stubs */
const base_segment_t* query_user_segment(x64emu_t* emu, uint16_t selector) {
    (void)emu; (void)selector;
    return NULL;
}
void* GetTLSBase(elfheader_t* h) { (void)h; return NULL; }
void SetFSBaseEmu(x64emu_t* emu, void* base) {
    if (emu) emu->segs_offs[_FS] = (uintptr_t)base;
}
void SetGSBaseEmu(x64emu_t* emu, void* base) {
    if (emu) emu->segs_offs[_GS] = (uintptr_t)base;
}

#include <pthread.h>

int box64_isAddressSpace32 = 0;
int box64_mapclean = 0;
int box64_cycle_log_initialized = 0;

void enter_critical_section(void) {}
void leave_critical_section(void) {}

int checkNolockMutex(void* m) {
    pthread_mutex_t* mutex = (pthread_mutex_t*)m;
    int ret = pthread_mutex_trylock(mutex);
    if (ret == 0) {
        pthread_mutex_unlock(mutex);
        return 0;
    }
    if (ret == EDEADLK)
        return 1;
    return 0;
}

uintptr_t AddAltJump(bridge_t* bridge, uintptr_t addr, uintptr_t jump_to_addr) {
    (void)bridge; (void)addr; (void)jump_to_addr;
    return 0;
}

char* box_strdup(const char* s) {
    return s ? strdup(s) : NULL;
}

void AddNewLibs(const char* list) { (void)list; }
void DetectUnityPlayer(char* filename) { (void)filename; }
void ParseVolatileMetadata(char* filename, void* addr) { (void)filename; (void)addr; }
