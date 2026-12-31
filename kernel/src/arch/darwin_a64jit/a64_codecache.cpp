/* =========================================================================
 * MAP_JIT Code Cache, Direct Branch Chaining, Reverse PC Lookup & IBTC
 * for anynt-a64jit on Apple Silicon macOS (arm64)
 *
 * Stage 2B Architecture:
 *   - Zero-malloc demand-paged mmap bump arenas (BlockEntry/PcMap/Chain/Link)
 *   - Lock-free RCU-style flat open-addressed ValidTable (guest_pc -> BlockEntry*)
 *   - Flat open-addressed metadata maps + intrusive lists (zero std::unordered_map)
 *   - Reused thread_local TranslateOutput & 256 KiB staging buffer
 *   - Lock-free parallel translation outside g_cc_mutex (with invalidation seq guard)
 *   - Single JitWriteGuard + eager incoming-chain patching + fused resolve_chain
 *   - Superblock-aware min/max guest PC range & signed PcMap guest_off support
 * ========================================================================= */

#include "a64jit_internal.hpp"

#include <fcntl.h>
#include <libkern/OSCacheControl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

constexpr size_t   kSlabBytes         = 128ULL * 1024ULL * 1024ULL; // 128 MiB MAP_JIT slab (every internal `b` fits +-128 MiB!)
constexpr uint32_t kBucketShift       = 17u;                        // 128 KiB per-thread lock-free bucket slot
constexpr size_t   kBucketBytes       = 1ULL << kBucketShift;
constexpr uint32_t kBucketsPerSlab    = static_cast<uint32_t>(kSlabBytes >> kBucketShift); // 1024 buckets / slab
constexpr uint32_t kDynBucketBlocks   = 2048u;                      // Sorted BlockEntry* slots per 128 KiB dynamic bucket
constexpr uint32_t kMaxSlabs          = 64;                         // 8 GiB virtual demand-paged capacity (Edge/LLVM/Rust)
constexpr size_t   kStagingBytes      = 256ULL * 1024ULL;           // 256 KiB RW staging buffer (fits full 4 KiB superblocks)
constexpr uint32_t kDefaultMaxInsns   = 1024u;                      // Full 4 KiB guest page (1024 x 4B insns)
constexpr uint64_t kGuestPageShift    = 12;
constexpr uint64_t kGuestPageSize     = 1ULL << kGuestPageShift;
constexpr uint64_t kGuestPageMask     = ~(kGuestPageSize - 1ULL);
constexpr size_t   kHostPageSize      = 16384ULL;

/* RAII guard toggling Apple Silicon APRR/SPRR JIT write protection */
struct JitWriteGuard {
    JitWriteGuard() noexcept  { pthread_jit_write_protect_np(0); }
    ~JitWriteGuard() noexcept { pthread_jit_write_protect_np(1); }
    JitWriteGuard(const JitWriteGuard&) = delete;
    JitWriteGuard& operator=(const JitWriteGuard&) = delete;
};

/* Fast 64-bit pointer/PC hash (4-byte aligned keys) */
inline uint32_t hash_u64(uint64_t k) noexcept {
    uint64_t h = (k >> 2) * 0x9E3779B97F4A7C15ULL;
    return static_cast<uint32_t>(h ^ (h >> 32));
}

inline uint32_t hash_page(uint64_t page_va) noexcept {
    uint64_t h = (page_va >> kGuestPageShift) * 0x9E3779B97F4A7C15ULL;
    return static_cast<uint32_t>(h ^ (h >> 32));
}

/* =========================================================================
 * Demand-Paged Bump-Pointer mmap Arena (Zero malloc/free per block!)
 * Immortal chunks: safe for lock-free / async-signal readers.
 * ========================================================================= */
template <typename T, size_t kChunkBytes>
struct BumpArena {
    static constexpr uint32_t kMaxChunks = 128;

    T*       cur{nullptr};
    size_t   used{0};
    size_t   cap{0};
    void*    chunks[kMaxChunks]{};
    uint32_t chunk_count{0};

    T* alloc(size_t count = 1) noexcept {
        if (count == 0) return nullptr;
        if (!cur || used + count > cap) {
            if (chunk_count >= kMaxChunks) return nullptr;
            size_t need = count * sizeof(T);
            size_t bytes = (need > kChunkBytes)
                               ? ((need + kHostPageSize - 1ULL) & ~(kHostPageSize - 1ULL))
                               : kChunkBytes;
            void* mem = mmap(nullptr, bytes,
                             PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANON,
                             -1, 0);
            if (mem == MAP_FAILED) return nullptr;
            chunks[chunk_count++] = mem;
            cur  = static_cast<T*>(mem);
            used = 0;
            cap  = bytes / sizeof(T);
        }
        T* p = cur + used;
        used += count;
        return p;
    }
};

struct ChainRecord;

/* Compact 48-byte SubEntry node (40% smaller than CodeBlockNode; cuts .jitcache load RAM/faults!) */
struct SubBlockNode {
    BlockEntry    blk;
    SubBlockNode* next;
};
static_assert(offsetof(SubBlockNode, blk) == 0, "SubBlockNode::blk must be at offset 0");

/* Extended BlockEntry keeping BlockEntry at offset 0 (zero ABI change to BlockEntry) */
struct CodeBlockNode {
    BlockEntry    blk;
    uint64_t      min_guest_pc;     /* Lowest guest VA translated in this block/superblock */
    uint64_t      max_guest_pc_end; /* Exclusive highest guest VA + 4 translated */
    SubBlockNode* sub_head;         /* Linked list of compact SubBlockNode entries */
    ChainRecord*  out_chains;       /* Linked list of outgoing ChainRecords */
};
static_assert(offsetof(CodeBlockNode, blk) == 0, "CodeBlockNode::blk must be at offset 0");

struct PageLinkNode {
    CodeBlockNode* node;
    PageLinkNode*  next;
};

struct ChainRecord {
    void*        patch_site;
    uint32_t     original_insn;
    uint16_t     patched;
    uint16_t     in_incoming;
    BlockEntry*  source_block;
    uint64_t     target_guest_pc;
    ChainRecord* next_incoming;
    ChainRecord* next_outgoing;
};

/* Lock-free readable sub-slab bucket (single-writer sorted ascending by host_code!) */
struct CodeBucket {
    uint8_t*                base{nullptr};
    size_t                  size{0};
    size_t                  used{0};
    BlockEntry**            blocks{nullptr};
    uint32_t                blocks_cap{0};
    std::atomic<uint32_t>   block_count{0};       // Published with release semantics
};

/* Lock-free readable slab descriptor with O(1) bucket_of[(host_pc - base) >> kBucketShift] */
struct CodeSlab {
    uint8_t*                 base{nullptr};
    size_t                   size{0};
    uint32_t                 next_bucket{0};
    std::atomic<CodeBucket*> bucket_of[kBucketsPerSlab]{};
};

} // namespace

/* =========================================================================
 * Lock-Free RCU-Style Open-Addressed ValidTable (guest_pc -> BlockEntry*)
 * Readers (including pure-ASM L2 IBTC refill in a64_trampoline.S) never take
 * any lock; writers serialize under g_cc_mutex.
 * ========================================================================= */
struct ValidSlot {
    std::atomic<uint64_t>    key;  /* 0 = empty; guest_pc (always >= 4) */
    std::atomic<BlockEntry*> val;  /* nullptr = tombstone/invalidated */
};
static_assert(sizeof(ValidSlot) == 16, "ValidSlot must be 16 bytes");
static_assert(offsetof(ValidSlot, key) == 0, "ValidSlot::key offset");
static_assert(offsetof(ValidSlot, val) == 8, "ValidSlot::val offset");

struct ValidTable {
    ValidSlot* slots{nullptr};
    uint32_t   cap{0};
    uint32_t   mask{0};
    uint32_t   occupied{0};
    uint32_t   live{0};
};
static_assert(offsetof(ValidTable, slots) == A64JIT_VT_OFF_SLOTS, "ValidTable::slots offset");
static_assert(offsetof(ValidTable, mask)  == A64JIT_VT_OFF_MASK,  "ValidTable::mask offset");

/* Exported to a64_trampoline.S for lock-free ASM L2 ValidTable fast-refill */
extern "C" {
std::atomic<ValidTable*> g_a64jit_valid_table{nullptr};
}

namespace {

ValidTable* alloc_valid_table(uint32_t cap) noexcept {
    size_t slot_bytes = static_cast<size_t>(cap) * sizeof(ValidSlot);
    void* mem = mmap(nullptr, slot_bytes,
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANON,
                     -1, 0);
    if (mem == MAP_FAILED) return nullptr;
    auto* tbl = new (std::nothrow) ValidTable();
    if (!tbl) {
        munmap(mem, slot_bytes);
        return nullptr;
    }
    tbl->slots    = static_cast<ValidSlot*>(mem);
    tbl->cap      = cap;
    tbl->mask     = cap - 1u;
    tbl->occupied = 0;
    tbl->live     = 0;
    return tbl;
}

/* =========================================================================
 * Mutex-Protected Flat Open-Addressed Pointer Map (uint64_t -> V*)
 * Keys 0 (empty) and 1 (tombstone) are reserved; all valid PCs/pages are >= 4.
 * ========================================================================= */
template <typename V, bool kPageHash = false>
struct FlatPtrMap {
    struct Slot {
        uint64_t key;
        V*       val;
    };

    Slot*    slots{nullptr};
    uint32_t cap{0};
    uint32_t mask{0};
    uint32_t occupied{0}; /* empty -> non-empty transitions (live + tombstones) */
    uint32_t live{0};

    static inline uint32_t hash_key(uint64_t k) noexcept {
        return kPageHash ? hash_page(k) : hash_u64(k);
    }

    bool init(uint32_t initial_cap) noexcept {
        if (slots) return true;
        return rehash(initial_cap);
    }

    bool rehash(uint32_t new_cap) noexcept {
        size_t bytes = static_cast<size_t>(new_cap) * sizeof(Slot);
        void* mem = mmap(nullptr, bytes,
                         PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANON,
                         -1, 0);
        if (mem == MAP_FAILED) return false;
        auto* ns = static_cast<Slot*>(mem);
        const uint32_t nmask = new_cap - 1u;
        uint32_t nlive = 0;
        if (slots) {
            for (uint32_t i = 0; i < cap; ++i) {
                uint64_t k = slots[i].key;
                if (k > 1ULL && slots[i].val != nullptr) {
                    uint32_t idx = hash_key(k) & nmask;
                    while (ns[idx].key != 0ULL) idx = (idx + 1u) & nmask;
                    ns[idx].key = k;
                    ns[idx].val = slots[i].val;
                    ++nlive;
                }
            }
            munmap(slots, static_cast<size_t>(cap) * sizeof(Slot));
        }
        slots    = ns;
        cap      = new_cap;
        mask     = nmask;
        occupied = nlive;
        live     = nlive;
        return true;
    }

    void ensure_space() noexcept {
        if (!slots) {
            rehash(16384u);
            return;
        }
        if (occupied * 2u >= cap) {
            uint32_t new_cap = (live * 4u >= cap) ? (cap * 2u) : cap;
            rehash(new_cap);
        }
    }

    void reserve_additional(uint32_t add) noexcept {
        if (!slots) {
            uint32_t c = 16384u;
            while (c < static_cast<uint64_t>(add) * 2ULL && c < (1u << 24)) c *= 2u;
            rehash(c);
            return;
        }
        const uint64_t need = (static_cast<uint64_t>(occupied) + add) * 2ULL;
        if (need > cap) {
            uint32_t c = cap;
            while (c < need && c < (1u << 24)) c *= 2u;
            rehash(c);
        }
    }

    Slot* find_slot(uint64_t k) noexcept {
        if (!slots || k <= 1ULL) return nullptr;
        uint32_t idx = hash_key(k) & mask;
        for (;;) {
            uint64_t sk = slots[idx].key;
            if (sk == 0ULL) return nullptr;
            if (sk == k) return &slots[idx];
            idx = (idx + 1u) & mask;
        }
    }

    V* find(uint64_t k) const noexcept {
        if (!slots || k <= 1ULL) return nullptr;
        uint32_t idx = hash_key(k) & mask;
        for (;;) {
            uint64_t sk = slots[idx].key;
            if (sk == 0ULL) return nullptr;
            if (sk == k) return slots[idx].val;
            idx = (idx + 1u) & mask;
        }
    }

    void erase_slot(Slot* s) noexcept {
        if (!s || s->key <= 1ULL) return;
        s->key = 1ULL;
        s->val = nullptr;
        --live;
    }

    /* Returns pointer to value slot, inserting with val=nullptr if absent. */
    V** get_or_insert_ptr(uint64_t k) noexcept {
        if (k <= 1ULL) return nullptr;
        ensure_space();
        if (!slots) return nullptr;
        uint32_t idx = hash_key(k) & mask;
        uint32_t first_tomb = UINT32_MAX;
        for (;;) {
            uint64_t sk = slots[idx].key;
            if (sk == k) {
                return &slots[idx].val;
            }
            if (sk == 0ULL) {
                uint32_t dst = (first_tomb != UINT32_MAX) ? first_tomb : idx;
                if (first_tomb == UINT32_MAX) ++occupied;
                slots[dst].key = k;
                slots[dst].val = nullptr;
                ++live;
                return &slots[dst].val;
            }
            if (sk == 1ULL && first_tomb == UINT32_MAX) {
                first_tomb = idx;
            }
            idx = (idx + 1u) & mask;
        }
    }

    void erase(uint64_t k) noexcept {
        if (!slots || k <= 1ULL) return;
        uint32_t idx = hash_key(k) & mask;
        for (;;) {
            uint64_t sk = slots[idx].key;
            if (sk == 0ULL) return;
            if (sk == k) {
                slots[idx].key = 1ULL;
                slots[idx].val = nullptr;
                --live;
                return;
            }
            idx = (idx + 1u) & mask;
        }
    }

    void clear() noexcept {
        if (!slots) return;
        /* Re-map fresh zeroed pages cleanly when table is large or non-empty */
        if (occupied > 0) {
            uint32_t keep_cap = (cap > 65536u) ? 16384u : cap;
            munmap(slots, static_cast<size_t>(cap) * sizeof(Slot));
            slots    = nullptr;
            cap      = 0;
            mask     = 0;
            occupied = 0;
            live     = 0;
            rehash(keep_cap);
        }
    }
};

/* =========================================================================
 * Global Code Cache State
 * ========================================================================= */

/* Lock-free readable slab registry (safe to read inside SIGBUS/SIGSEGV handler!) */
CodeSlab              g_slabs[kMaxSlabs];
std::atomic<uint32_t> g_slab_count{0};

/* Lock-free readable invalidation seq & presence flag (g_a64jit_valid_table is exported extern "C") */
std::atomic<uint64_t>    g_invalidation_seq{1};
std::atomic<bool>        g_has_any_blocks{false};

/* Mutex-protected compilation / invalidation / chaining metadata */
std::mutex g_cc_mutex;
bool       g_cc_initialized = false;

/* Retired ValidTables kept live for lock-free concurrent readers */
std::vector<ValidTable*> g_retired_valid_tables;

/* Zero-malloc demand-paged bump arenas (all allocations under g_cc_mutex) */
BumpArena<CodeBlockNode, 4ULL * 1024ULL * 1024ULL> g_block_arena;
BumpArena<SubBlockNode,  4ULL * 1024ULL * 1024ULL> g_sub_arena;
BumpArena<ChainRecord,   4ULL * 1024ULL * 1024ULL> g_chain_arena;
BumpArena<PageLinkNode,  2ULL * 1024ULL * 1024ULL> g_pagelink_arena;
BumpArena<CodeBucket,    256ULL * 1024ULL>         g_bucket_arena;
BumpArena<BlockEntry*,   4ULL * 1024ULL * 1024ULL> g_blockptr_arena;

/* Registry of all allocated CodeBuckets (for exit-time .jitcache bucketing) */
std::vector<CodeBucket*> g_all_buckets;
bool                     g_has_lazy_image_pages = false;

/* Flat open-addressed metadata maps (protected by g_cc_mutex) */
FlatPtrMap<PageLinkNode, true>  g_page_to_blocks;  // 4K page VA -> intrusive list of CodeBlockNode*
FlatPtrMap<ChainRecord,  false> g_incoming_chains; // target_guest_pc -> intrusive list of ChainRecord*

/* =========================================================================
 * Lock-Free & Locked ValidTable Operations
 * ========================================================================= */

inline BlockEntry* valid_table_lookup_lockfree(uint64_t guest_pc) noexcept {
    ValidTable* tbl = g_a64jit_valid_table.load(std::memory_order_acquire);
    if (!tbl) return nullptr;
    const uint32_t mask = tbl->mask;
    uint32_t idx = hash_u64(guest_pc) & mask;
    for (;;) {
        const uint64_t k = tbl->slots[idx].key.load(std::memory_order_acquire);
        if (k == 0ULL) return nullptr;
        if (k == guest_pc) {
            BlockEntry* blk = tbl->slots[idx].val.load(std::memory_order_acquire);
            if (blk && std::atomic_ref<uint32_t>(blk->valid).load(std::memory_order_acquire) != 0u) {
                return blk;
            }
            return nullptr;
        }
        idx = (idx + 1u) & mask;
    }
}

void valid_table_grow_locked(uint32_t min_cap = 0) {
    ValidTable* old_tbl = g_a64jit_valid_table.load(std::memory_order_relaxed);
    uint32_t new_cap = 1u << 17; // 131,072 slots = 2 MiB virtual demand-paged
    if (old_tbl) {
        new_cap = (old_tbl->live * 4u >= old_tbl->cap) ? (old_tbl->cap * 2u) : old_tbl->cap;
    }
    while (new_cap < min_cap && new_cap < (1u << 26)) {
        new_cap *= 2u;
    }
    ValidTable* new_tbl = alloc_valid_table(new_cap);
    if (!new_tbl) return;

    if (old_tbl) {
        const uint32_t nmask = new_tbl->mask;
        for (uint32_t i = 0; i < old_tbl->cap; ++i) {
            uint64_t k = old_tbl->slots[i].key.load(std::memory_order_relaxed);
            if (k == 0ULL) continue;
            BlockEntry* blk = old_tbl->slots[i].val.load(std::memory_order_relaxed);
            if (!blk || blk->valid == 0u) continue;
            uint32_t idx = hash_u64(k) & nmask;
            while (new_tbl->slots[idx].key.load(std::memory_order_relaxed) != 0ULL) {
                idx = (idx + 1u) & nmask;
            }
            new_tbl->slots[idx].val.store(blk, std::memory_order_relaxed);
            new_tbl->slots[idx].key.store(k, std::memory_order_relaxed);
            ++new_tbl->occupied;
            ++new_tbl->live;
        }
        g_retired_valid_tables.push_back(old_tbl);
    }

    g_a64jit_valid_table.store(new_tbl, std::memory_order_release);
}

void valid_table_reserve_locked(uint32_t additional_entries) {
    ValidTable* tbl = g_a64jit_valid_table.load(std::memory_order_relaxed);
    const uint64_t need_slots = (static_cast<uint64_t>(tbl ? tbl->occupied : 0u) + additional_entries) * 2ULL + 16ULL;
    if (!tbl || need_slots > tbl->cap) {
        uint32_t cap = tbl ? tbl->cap : (1u << 17);
        while (cap < need_slots && cap < (1u << 26)) cap *= 2u;
        valid_table_grow_locked(cap);
    }
}

void valid_table_insert_locked(uint64_t guest_pc, BlockEntry* blk) {
    ValidTable* tbl = g_a64jit_valid_table.load(std::memory_order_relaxed);
    if (!tbl || tbl->occupied * 2u >= tbl->cap) {
        valid_table_grow_locked();
        tbl = g_a64jit_valid_table.load(std::memory_order_relaxed);
        if (!tbl) return;
    }
    const uint32_t mask = tbl->mask;
    uint32_t idx = hash_u64(guest_pc) & mask;
    for (;;) {
        uint64_t k = tbl->slots[idx].key.load(std::memory_order_relaxed);
        if (k == guest_pc) {
            BlockEntry* prev = tbl->slots[idx].val.load(std::memory_order_relaxed);
            tbl->slots[idx].val.store(blk, std::memory_order_release);
            if (!prev) ++tbl->live;
            return;
        }
        if (k == 0ULL) {
            /* Publish val BEFORE key so lock-free readers never observe a key with null/stale val */
            tbl->slots[idx].val.store(blk, std::memory_order_release);
            tbl->slots[idx].key.store(guest_pc, std::memory_order_release);
            ++tbl->occupied;
            ++tbl->live;
            return;
        }
        idx = (idx + 1u) & mask;
    }
}

/* Single-probe insert-if-absent used during bulk .jitcache loading (caller reserved space!) */
inline bool valid_table_insert_if_absent_locked(ValidTable* tbl, uint64_t guest_pc, BlockEntry* blk) noexcept {
    const uint32_t mask = tbl->mask;
    uint32_t idx = hash_u64(guest_pc) & mask;
    for (;;) {
        const uint64_t k = tbl->slots[idx].key.load(std::memory_order_relaxed);
        if (k == guest_pc) {
            BlockEntry* prev = tbl->slots[idx].val.load(std::memory_order_relaxed);
            if (prev && prev->valid) return false;
            tbl->slots[idx].val.store(blk, std::memory_order_release);
            if (!prev) ++tbl->live;
            return true;
        }
        if (k == 0ULL) {
            tbl->slots[idx].val.store(blk, std::memory_order_release);
            tbl->slots[idx].key.store(guest_pc, std::memory_order_release);
            ++tbl->occupied;
            ++tbl->live;
            return true;
        }
        idx = (idx + 1u) & mask;
    }
}

void valid_table_erase_locked(uint64_t guest_pc, BlockEntry* expected_blk) noexcept {
    ValidTable* tbl = g_a64jit_valid_table.load(std::memory_order_relaxed);
    if (!tbl) return;
    const uint32_t mask = tbl->mask;
    uint32_t idx = hash_u64(guest_pc) & mask;
    for (;;) {
        uint64_t k = tbl->slots[idx].key.load(std::memory_order_relaxed);
        if (k == 0ULL) return;
        if (k == guest_pc) {
            if (tbl->slots[idx].val.load(std::memory_order_relaxed) == expected_blk) {
                /* Leave key intact so concurrent lock-free probe chains never break */
                tbl->slots[idx].val.store(nullptr, std::memory_order_release);
                --tbl->live;
            }
            return;
        }
        idx = (idx + 1u) & mask;
    }
}

/* Encode ARM64 unconditional `b imm26`. Returns false if out of +-128 MiB range. */
inline bool encode_arm64_b(void* from, void* to, uint32_t* out_insn) noexcept {
    int64_t disp = reinterpret_cast<intptr_t>(to) - reinterpret_cast<intptr_t>(from);
    if ((disp & 3) != 0) return false;
    int64_t imm26 = disp >> 2;
    if (imm26 < -(1LL << 25) || imm26 >= (1LL << 25)) return false;
    *out_insn = 0x14000000u | (static_cast<uint32_t>(imm26) & 0x03FFFFFFu);
    return true;
}

/* Allocate a new 128 MiB MAP_JIT code slab (caller holds g_cc_mutex) */
CodeSlab* allocate_new_slab_locked() {
    uint32_t idx = g_slab_count.load(std::memory_order_relaxed);
    if (idx >= kMaxSlabs) return nullptr;

    void* hint = nullptr;
    if (idx > 0) {
        hint = g_slabs[idx - 1].base + g_slabs[idx - 1].size;
    }

    void* mem = mmap(hint, kSlabBytes,
                     PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANON | MAP_JIT,
                     -1, 0);
    if (mem == MAP_FAILED) {
        return nullptr;
    }

    CodeSlab& s = g_slabs[idx];
    s.base        = static_cast<uint8_t*>(mem);
    s.size        = kSlabBytes;
    s.next_bucket = 0u;
    for (uint32_t i = 0; i < kBucketsPerSlab; ++i) {
        s.bucket_of[i].store(nullptr, std::memory_order_relaxed);
    }

    g_slab_count.store(idx + 1, std::memory_order_release);
    return &s;
}

bool ensure_init_locked() {
    if (g_cc_initialized) return true;
    if (!allocate_new_slab_locked()) return false;
    if (!g_a64jit_valid_table.load(std::memory_order_relaxed)) {
        /* 262,144 slots (4 MiB virtual demand-paged): eliminates 131K->262K rehash on big compilers */
        ValidTable* tbl = alloc_valid_table(1u << 18);
        if (!tbl) return false;
        g_a64jit_valid_table.store(tbl, std::memory_order_release);
    }
    g_page_to_blocks.init(16384u);
    g_incoming_chains.init(32768u);
    g_cc_initialized = true;
    return true;
}

/* Carve a contiguous CodeBucket of `num_slots` x 256 KiB from MAP_JIT slab (caller holds g_cc_mutex) */
CodeBucket* alloc_bucket_locked(uint32_t num_slots, uint32_t block_cap) {
    if (num_slots == 0 || num_slots > kBucketsPerSlab || block_cap == 0) return nullptr;
    if (!ensure_init_locked()) return nullptr;

    uint32_t count = g_slab_count.load(std::memory_order_relaxed);
    CodeSlab* s = (count > 0) ? &g_slabs[count - 1] : nullptr;
    if (!s || s->next_bucket + num_slots > kBucketsPerSlab) {
        s = allocate_new_slab_locked();
        if (!s || num_slots > kBucketsPerSlab) return nullptr;
    }

    CodeBucket* b = g_bucket_arena.alloc(1);
    BlockEntry** ptrs = g_blockptr_arena.alloc(block_cap);
    if (!b || !ptrs) return nullptr;

    const uint32_t start_slot = s->next_bucket;
    s->next_bucket += num_slots;

    b->base       = s->base + (static_cast<size_t>(start_slot) << kBucketShift);
    b->size       = static_cast<size_t>(num_slots) << kBucketShift;
    b->used       = 0;
    b->blocks     = ptrs;
    b->blocks_cap = block_cap;
    b->block_count.store(0, std::memory_order_relaxed);

    for (uint32_t i = 0; i < num_slots; ++i) {
        s->bucket_of[start_slot + i].store(b, std::memory_order_release);
    }
    g_all_buckets.push_back(b);
    return b;
}

/* Locate the `ldr x17, [x16, #FN_CHAIN_MISS]` word inside a chain-miss L_stub.
 * Returns nullptr if `patch_site` is already patched, not a `b L_stub`, or already promoted. */
inline uint32_t* find_cross_slab_chain_stub_ldr(void* patch_site) noexcept {
    if (!patch_site) return nullptr;
    constexpr uint32_t kLdrX17ChainMiss  = 0xF9400000u | ((A64JIT_TS_OFF_FN_CHAIN_MISS  >> 3) << 10) | (16u << 5) | 17u;
    constexpr uint32_t kBrX17            = 0xD61F0220u;
    static_assert(kLdrX17ChainMiss == 0xF9404211u, "FN_CHAIN_MISS ldr encoding mismatch");

    const uint32_t insn = std::atomic_ref<uint32_t>(*reinterpret_cast<uint32_t*>(patch_site))
                              .load(std::memory_order_acquire);
    if ((insn & 0xFC000000u) != 0x14000000u) return nullptr;
    const int32_t disp_words = static_cast<int32_t>(insn << 6) >> 6;
    if (disp_words <= 0) return nullptr; /* Chain stubs are always emitted in the block tail */

    uint32_t* stub = reinterpret_cast<uint32_t*>(patch_site) + disp_words;
    if (!a64jit_codecache_is_jit_pc(reinterpret_cast<uint64_t>(stub)) ||
        !a64jit_codecache_is_jit_pc(reinterpret_cast<uint64_t>(stub + 18))) {
        return nullptr;
    }
    for (uint32_t k = 0; k < 18u; ++k) {
        if (std::atomic_ref<uint32_t>(stub[k]).load(std::memory_order_acquire) == kLdrX17ChainMiss &&
            stub[k + 1u] == kBrX17) {
            return &stub[k];
        }
    }
    return nullptr;
}

/* Permanently promote an out-of-range (> +-128 MiB cross-slab) chain stub from
 * slow C++ _a64jit_chain_miss to ~15-cycle pure-ASM _a64jit_ibtc_lookup!
 * 100% SMC-safe because IBTC clears on invalidation. (Caller holds g_cc_mutex & JitWriteGuard.) */
inline void promote_cross_slab_stub_writable(void* patch_site) noexcept {
    constexpr uint32_t kLdrX17IbtcLookup = 0xF9400000u | ((A64JIT_TS_OFF_FN_IBTC_LOOKUP >> 3) << 10) | (16u << 5) | 17u;
    static_assert(kLdrX17IbtcLookup == 0xF9403E11u, "FN_IBTC_LOOKUP ldr encoding mismatch");
    if (uint32_t* word = find_cross_slab_chain_stub_ldr(patch_site)) {
        std::atomic_ref<uint32_t>(*word).store(kLdrX17IbtcLookup, std::memory_order_release);
        sys_icache_invalidate(word, sizeof(uint32_t));
    }
}

inline void promote_cross_slab_stub_locked(void* patch_site) noexcept {
    if (find_cross_slab_chain_stub_ldr(patch_site) != nullptr) {
        JitWriteGuard write_guard;
        promote_cross_slab_stub_writable(patch_site);
    }
}

inline void promote_cross_slab_stub(void* patch_site) noexcept {
    if (find_cross_slab_chain_stub_ldr(patch_site) == nullptr) return;
    std::lock_guard<std::mutex> lock(g_cc_mutex);
    promote_cross_slab_stub_locked(patch_site);
}

/* Patch a single ChainRecord in-place (caller holds g_cc_mutex & JitWriteGuard) */
inline void patch_chain_record_writable(ChainRecord* rec, BlockEntry* target) noexcept {
    if (!rec || !target || !target->valid) return;
    if (!rec->source_block || !rec->source_block->valid) return;

    uint32_t b_insn = 0;
    if (!encode_arm64_b(rec->patch_site, target->host_direct_entry(), &b_insn)) {
        promote_cross_slab_stub_writable(rec->patch_site);
        return;
    }

    std::atomic_ref<uint32_t>(*reinterpret_cast<uint32_t*>(rec->patch_site))
        .store(b_insn, std::memory_order_release);
    sys_icache_invalidate(rec->patch_site, sizeof(uint32_t));
    rec->patched = 1u;
    g_a64jit_stats.chain_patches.fetch_add(1, std::memory_order_relaxed);
}

/* Eagerly patch all live unpatched incoming chains targeting `target`
 * (caller holds g_cc_mutex & JitWriteGuard, and target's icache & slab entry are already live) */
void patch_incoming_chains_writable(BlockEntry* target) noexcept {
    auto* slot = g_incoming_chains.find_slot(target->guest_pc);
    if (!slot || !slot->val) return;

    ChainRecord* kept_head = nullptr;
    ChainRecord** kept_tail = &kept_head;
    for (ChainRecord* rec = slot->val; rec != nullptr; ) {
        ChainRecord* next = rec->next_incoming;
        if (rec->source_block && rec->source_block->valid) {
            if (!rec->patched) {
                patch_chain_record_writable(rec, target);
            }
            rec->next_incoming = nullptr;
            *kept_tail = rec;
            kept_tail = &rec->next_incoming;
        }
        rec = next;
    }
    if (kept_head) {
        slot->val = kept_head;
    } else {
        g_incoming_chains.erase_slot(slot);
    }
}

/* Unlink all incoming chained branches targeting `target_guest_pc`
 * (caller holds g_cc_mutex & JitWriteGuard) */
void unlink_incoming_chains_writable(uint64_t target_guest_pc) noexcept {
    auto* slot = g_incoming_chains.find_slot(target_guest_pc);
    if (!slot || !slot->val) return;

    ChainRecord* kept_head = nullptr;
    ChainRecord** kept_tail = &kept_head;
    for (ChainRecord* rec = slot->val; rec != nullptr; ) {
        ChainRecord* next = rec->next_incoming;
        if (rec->patched) {
            std::atomic_ref<uint32_t>(*reinterpret_cast<uint32_t*>(rec->patch_site))
                .store(rec->original_insn, std::memory_order_release);
            sys_icache_invalidate(rec->patch_site, sizeof(uint32_t));
            rec->patched = 0u;
        }
        /* Keep records from still-valid source blocks so they re-chain cleanly later */
        if (rec->source_block && rec->source_block->valid) {
            rec->next_incoming = nullptr;
            *kept_tail = rec;
            kept_tail = &rec->next_incoming;
        }
        rec = next;
    }

    if (kept_head) {
        slot->val = kept_head;
    } else {
        g_incoming_chains.erase_slot(slot);
    }
}

void patch_single_site_locked(void* patch_site, BlockEntry* target) noexcept {
    if (!patch_site || !target || !target->valid) return;
    uint32_t b_insn = 0;
    if (!encode_arm64_b(patch_site, target->host_direct_entry(), &b_insn)) {
        promote_cross_slab_stub_locked(patch_site);
        return;
    }
    ChainRecord* head = g_incoming_chains.find(target->guest_pc);
    for (ChainRecord* rec = head; rec != nullptr; rec = rec->next_incoming) {
        if (rec->patch_site == patch_site) {
            if (!rec->patched && rec->source_block && rec->source_block->valid) {
                JitWriteGuard write_guard;
                patch_chain_record_writable(rec, target);
            }
            return;
        }
    }
}

void invalidate_page_slot_locked(FlatPtrMap<PageLinkNode, true>::Slot* slot,
                                 uint64_t inv_start,
                                 uint64_t inv_end,
                                 std::vector<CodeBlockNode*>& affected) {
    if (!slot || !slot->val) return;

    PageLinkNode* kept_head = nullptr;
    PageLinkNode** kept_tail = &kept_head;

    for (PageLinkNode* link = slot->val; link != nullptr; ) {
        PageLinkNode* next = link->next;
        CodeBlockNode* node = link->node;
        if (!node || !node->blk.valid) {
            link = next;
            continue;
        }
        if (node->min_guest_pc < inv_end && inv_start < node->max_guest_pc_end) {
            if (std::atomic_ref<uint32_t>(node->blk.valid).exchange(0u, std::memory_order_acq_rel) != 0u) {
                affected.push_back(node);
            }
        } else {
            link->next = nullptr;
            *kept_tail = link;
            kept_tail = &link->next;
        }
        link = next;
    }

    if (kept_head) {
        slot->val = kept_head;
    } else {
        g_page_to_blocks.erase_slot(slot);
    }
}

void invalidate_lazy_image_pages_locked(uint64_t inv_start,
                                        uint64_t inv_end,
                                        std::vector<CodeBlockNode*>& affected);
void materialize_lazy_incoming_for_range_locked(uint64_t start, uint64_t end);
void materialize_all_lazy_incoming_locked();
void mark_registered_images_dirty_locked(uint64_t start, uint64_t end);

} // namespace

/* =========================================================================
 * CodeCache API
 * ========================================================================= */

int a64jit_codecache_init(void) {
    std::lock_guard<std::mutex> lock(g_cc_mutex);
    if (!ensure_init_locked()) {
        return -ENOMEM;
    }
    return 0;
}

bool a64jit_codecache_has_block(uint64_t guest_pc) {
    if (guest_pc == 0 || (guest_pc & 3ULL) != 0) {
        return false;
    }
    return valid_table_lookup_lockfree(guest_pc) != nullptr;
}

/* Fused fast-path used by a64_runtime.cpp (caller already verified exec permission & page_end).
 * Translates, copies into thread-local MAP_JIT CodeBucket, and flushes icache 100% OUTSIDE
 * g_cc_mutex so parallel CoreCLR RyuJIT / multi-threaded workers never contend on APRR/icache! */
BlockEntry* a64jit_codecache_get_or_compile_checked(ThreadState* /*ts*/,
                                                    uint64_t guest_pc,
                                                    uint64_t page_end,
                                                    void* caller_patch_site) {
    if (guest_pc == 0 || (guest_pc & 3ULL) != 0) {
        return nullptr;
    }

    /* 1. 100% Lock-free fast-path lookup (zero mutex, zero syscalls on hit!) */
    if (BlockEntry* hit = valid_table_lookup_lockfree(guest_pc)) {
        if (caller_patch_site != nullptr) {
            uint32_t b_insn = 0;
            if (!encode_arm64_b(caller_patch_site, hit->host_direct_entry(), &b_insn)) {
                promote_cross_slab_stub(caller_patch_site);
                return hit;
            }
            std::lock_guard<std::mutex> lock(g_cc_mutex);
            if (hit->valid) {
                patch_single_site_locked(caller_patch_site, hit);
            }
        }
        return hit;
    }

    /* 2. Per-thread reused buffers & exclusive lock-free MAP_JIT sub-slab bucket + arenas */
    static thread_local std::vector<uint32_t> tl_staging;
    static thread_local TranslateOutput       tl_out;
    static thread_local std::vector<uint32_t> tl_orig_insns;
    static thread_local std::vector<uint8_t>  tl_prepatched;
    static thread_local CodeBucket*           tl_bucket = nullptr;
    static thread_local BumpArena<CodeBlockNode, 1ULL * 1024ULL * 1024ULL> tl_block_arena;
    static thread_local BumpArena<SubBlockNode,  1ULL * 1024ULL * 1024ULL> tl_sub_arena;
    static thread_local BumpArena<PcMapEntry,    2ULL * 1024ULL * 1024ULL> tl_pcmap_arena;

    if (tl_staging.empty()) {
        tl_staging.resize(kStagingBytes / sizeof(uint32_t));
        tl_out.pc_map.reserve(1024);
        tl_out.chain_sites.reserve(128);
        tl_out.sub_entries.reserve(128);
        tl_orig_insns.reserve(128);
        tl_prepatched.reserve(128);
    }

    for (int attempt = 0; attempt < 3; ++attempt) {
        /* Attempts 0..1 run 100% lock-free (parallel translate + MAP_JIT copy + icache flush).
         * If concurrent SMC invalidations race twice, attempt 2 holds g_cc_mutex end-to-end
         * so forward progress is 100% deterministic and never returns nullptr on a race! */
        std::unique_lock<std::mutex> lock(g_cc_mutex, std::defer_lock);
        if (attempt == 2) {
            lock.lock();
            if (!ensure_init_locked()) return nullptr;
            if (BlockEntry* existing = valid_table_lookup_lockfree(guest_pc)) {
                if (caller_patch_site != nullptr) {
                    patch_single_site_locked(caller_patch_site, existing);
                }
                return existing;
            }
        }

        const uint64_t inv_seq_before = g_invalidation_seq.load(std::memory_order_acquire);

        TranslateInput in{};
        in.guest_pc        = guest_pc;
        in.guest_end_va    = page_end;
        in.max_guest_insns = kDefaultMaxInsns;
        in.max_host_bytes  = static_cast<uint32_t>(tl_staging.size() * sizeof(uint32_t));
        in.ts_tsd_offset   = g_ts_tsd_offset;
        in.ctr_el0_value   = g_synthetic_ctr_el0;
        in.kusd_host_va    = reinterpret_cast<uint64_t>(g_kusd_rw.load(std::memory_order_acquire));
        in.wow32_base      = g_wow32_base.load(std::memory_order_acquire);

        tl_out.sub_entries.clear();
        if (!a64jit_translate_block(in, tl_staging.data(), tl_out) || !tl_out.ok || tl_out.host_size == 0) {
            return nullptr;
        }

        const size_t aligned = (tl_out.host_size + 15ULL) & ~15ULL;
        if (!tl_bucket || (tl_bucket->used + aligned > tl_bucket->size) ||
            (tl_bucket->block_count.load(std::memory_order_relaxed) >= tl_bucket->blocks_cap)) {
            const uint32_t need_slots = std::max<uint32_t>(1u, static_cast<uint32_t>((aligned + kBucketBytes - 1ULL) >> kBucketShift));
            if (lock.owns_lock()) {
                tl_bucket = alloc_bucket_locked(need_slots, kDynBucketBlocks);
            } else {
                std::lock_guard<std::mutex> alloc_lock(g_cc_mutex);
                tl_bucket = alloc_bucket_locked(need_slots, kDynBucketBlocks);
            }
            if (!tl_bucket || aligned > tl_bucket->size) return nullptr;
        }

        uint8_t* host_code = tl_bucket->base + tl_bucket->used;
        tl_bucket->used += aligned;

        CodeBlockNode* node = tl_block_arena.alloc(1);
        if (!node) return nullptr;
        node->sub_head   = nullptr;
        node->out_chains = nullptr;

        BlockEntry* blk = &node->blk;
        blk->guest_pc     = guest_pc;
        blk->guest_size   = tl_out.guest_size;
        blk->host_size    = tl_out.host_size;
        blk->host_code    = host_code;
        blk->pc_map_count = static_cast<uint32_t>(tl_out.pc_map.size());
        blk->valid        = 0u; /* Set to 1u only when published under g_cc_mutex */

        if (!tl_out.pc_map.empty()) {
            PcMapEntry* pcmap_arr = tl_pcmap_arena.alloc(tl_out.pc_map.size());
            if (!pcmap_arr) return nullptr;
            std::memcpy(pcmap_arr, tl_out.pc_map.data(), tl_out.pc_map.size() * sizeof(PcMapEntry));
            blk->pc_map = pcmap_arr;
        } else {
            blk->pc_map = nullptr;
        }

        /* Compute exact [min_guest_pc, max_guest_pc_end) span */
        uint64_t min_gpc     = guest_pc;
        uint64_t max_gpc_end = guest_pc + std::max<uint32_t>(tl_out.guest_size, 4u);
        for (const auto& e : tl_out.pc_map) {
            const uint64_t g = static_cast<uint64_t>(
                static_cast<int64_t>(guest_pc) + static_cast<int64_t>(static_cast<int32_t>(e.guest_off)));
            if (g < min_gpc) min_gpc = g;
            if (g + 4ULL > max_gpc_end) max_gpc_end = g + 4ULL;
        }

        /* Allocate compact SubBlockNode entries lock-free from thread-local arena */
        for (const auto& se : tl_out.sub_entries) {
            if (se.host_off + A64JIT_BLOCK_DIRECT_OFFSET > tl_out.host_size) continue;
            const uint64_t sub_gpc = static_cast<uint64_t>(
                static_cast<int64_t>(guest_pc) + static_cast<int64_t>(static_cast<int32_t>(se.guest_off)));
            if (sub_gpc == 0 || (sub_gpc & 3ULL) != 0 || sub_gpc == guest_pc) continue;
            if (valid_table_lookup_lockfree(sub_gpc) != nullptr) continue;

            bool dup = false;
            for (SubBlockNode* s = node->sub_head; s != nullptr; s = s->next) {
                if (s->blk.guest_pc == sub_gpc) { dup = true; break; }
            }
            if (dup) continue;

            SubBlockNode* snode = tl_sub_arena.alloc(1);
            if (!snode) break;
            snode->blk.guest_pc  = sub_gpc;
            snode->blk.host_size = tl_out.host_size - se.host_off;
            snode->blk.host_code = host_code + se.host_off;
            snode->next          = node->sub_head;
            node->sub_head       = snode;

            if (sub_gpc < min_gpc) min_gpc = sub_gpc;
            if (sub_gpc + 4ULL > max_gpc_end) max_gpc_end = sub_gpc + 4ULL;
        }

        node->min_guest_pc     = min_gpc;
        node->max_guest_pc_end = max_gpc_end;

        /* Pre-patch outgoing chains directly in RW tl_staging BEFORE MAP_JIT copy (lock-free!) */
        const size_t n_sites = tl_out.chain_sites.size();
        tl_orig_insns.resize(n_sites);
        tl_prepatched.resize(n_sites);
        uint32_t prepatched_count = 0;

        for (size_t i = 0; i < n_sites; ++i) {
            const auto& site = tl_out.chain_sites[i];
            if (site.host_off + 4u > tl_out.host_size) {
                tl_orig_insns[i] = 0;
                tl_prepatched[i] = 0;
                continue;
            }
            uint32_t orig_insn = tl_staging[site.host_off >> 2];
            tl_orig_insns[i] = orig_insn;
            tl_prepatched[i] = 0;

            BlockEntry* target_blk = nullptr;
            if (site.target_guest_pc == guest_pc) {
                target_blk = blk;
            } else {
                target_blk = valid_table_lookup_lockfree(site.target_guest_pc);
                if (!target_blk && node->sub_head) {
                    for (SubBlockNode* s = node->sub_head; s != nullptr; s = s->next) {
                        if (s->blk.guest_pc == site.target_guest_pc) {
                            target_blk = &s->blk;
                            break;
                        }
                    }
                }
            }
            if (target_blk) {
                uint32_t b_insn = 0;
                if (encode_arm64_b(host_code + site.host_off, target_blk->host_direct_entry(), &b_insn)) {
                    tl_staging[site.host_off >> 2] = b_insn;
                    tl_prepatched[i] = 1;
                    ++prepatched_count;
                }
            }
        }

        /* Publish into exclusive thread-local sorted CodeBucket BEFORE code becomes visible */
        const uint32_t slot = tl_bucket->block_count.load(std::memory_order_relaxed);
        tl_bucket->blocks[slot] = blk;
        tl_bucket->block_count.store(slot + 1, std::memory_order_release);

        /* 100% LOCK-FREE MAP_JIT write + cross-core icache flush (per-thread APR_EL0!) */
        {
            JitWriteGuard write_guard;
            std::memcpy(host_code, tl_staging.data(), tl_out.host_size);
            sys_icache_invalidate(host_code, tl_out.host_size);
        }

        /* 3. Ultra-short ~80ns g_cc_mutex publish (NO memcpy, NO icache flush unless incoming chains exist!) */
        {
            if (!lock.owns_lock()) {
                lock.lock();
            }
            if (!ensure_init_locked()) {
                return nullptr;
            }

            if (BlockEntry* existing = valid_table_lookup_lockfree(guest_pc)) {
                if (caller_patch_site != nullptr) {
                    patch_single_site_locked(caller_patch_site, existing);
                }
                return existing;
            }

            /* If any SMC invalidation raced with our lock-free compile/pre-patch, discard & retry!
             * (On attempt == 2 we held g_cc_mutex the whole time, so inv_seq cannot have changed.) */
            if (attempt < 2 && g_invalidation_seq.load(std::memory_order_acquire) != inv_seq_before) {
                continue;
            }

            /* Mark parent & deduplicated SubEntries live BEFORE registering/patching chains */
            std::atomic_ref<uint32_t>(blk->valid).store(1u, std::memory_order_release);
            for (SubBlockNode* s = node->sub_head; s != nullptr; s = s->next) {
                if (valid_table_lookup_lockfree(s->blk.guest_pc) == nullptr) {
                    std::atomic_ref<uint32_t>(s->blk.valid).store(1u, std::memory_order_release);
                }
            }

            /* Register outgoing ChainRecords (safe: inv_seq unchanged => pre-patched targets still live!) */
            for (size_t i = 0; i < n_sites; ++i) {
                const auto& site = tl_out.chain_sites[i];
                if (site.host_off + 4u > tl_out.host_size) continue;
                ChainRecord* rec = g_chain_arena.alloc(1);
                if (!rec) continue;
                rec->patch_site      = host_code + site.host_off;
                rec->original_insn   = tl_orig_insns[i];
                rec->patched         = tl_prepatched[i];
                rec->in_incoming     = 1u;
                rec->source_block    = blk;
                rec->target_guest_pc = site.target_guest_pc;
                rec->next_incoming   = nullptr;
                rec->next_outgoing   = node->out_chains;
                node->out_chains     = rec;

                if (ChainRecord** islot = g_incoming_chains.get_or_insert_ptr(site.target_guest_pc)) {
                    rec->next_incoming = *islot;
                    *islot = rec;
                }
            }
            if (prepatched_count > 0) {
                g_a64jit_stats.chain_patches.fetch_add(prepatched_count, std::memory_order_relaxed);
            }

            /* Only toggle JitWriteGuard under lock if an incoming caller branch is actually waiting! */
            bool has_incoming = (g_incoming_chains.find_slot(guest_pc) != nullptr);
            if (!has_incoming) {
                for (SubBlockNode* s = node->sub_head; s != nullptr; s = s->next) {
                    if (s->blk.valid && g_incoming_chains.find_slot(s->blk.guest_pc) != nullptr) {
                        has_incoming = true;
                        break;
                    }
                }
            }
            if (has_incoming) {
                JitWriteGuard write_guard;
                patch_incoming_chains_writable(blk);
                for (SubBlockNode* s = node->sub_head; s != nullptr; s = s->next) {
                    if (s->blk.valid) {
                        patch_incoming_chains_writable(&s->blk);
                    }
                }
            }

            /* Register parent & live sub-entries in lock-free ValidTable and 4 KiB page buckets */
            valid_table_insert_locked(guest_pc, blk);
            for (SubBlockNode* s = node->sub_head; s != nullptr; s = s->next) {
                if (s->blk.valid) {
                    valid_table_insert_locked(s->blk.guest_pc, &s->blk);
                }
            }

            const uint64_t start_page = min_gpc & kGuestPageMask;
            const uint64_t end_page   = (max_gpc_end - 1ULL) & kGuestPageMask;
            for (uint64_t p = start_page; ; p += kGuestPageSize) {
                if (PageLinkNode** pslot = g_page_to_blocks.get_or_insert_ptr(p)) {
                    if (PageLinkNode* link = g_pagelink_arena.alloc(1)) {
                        link->node = node;
                        link->next = *pslot;
                        *pslot = link;
                    }
                }
                if (p == end_page) break;
            }

            if (!g_has_any_blocks.load(std::memory_order_relaxed)) {
                g_has_any_blocks.store(true, std::memory_order_release);
            }
            g_a64jit_stats.blocks_compiled.fetch_add(1, std::memory_order_relaxed);
            return blk;
        }
    }
    return nullptr;
}

BlockEntry* a64jit_codecache_get_or_compile(ThreadState* ts, uint64_t guest_pc) {
    if (guest_pc == 0 || (guest_pc & 3ULL) != 0) {
        return nullptr;
    }
    if (BlockEntry* hit = valid_table_lookup_lockfree(guest_pc)) {
        return hit;
    }
    uint64_t page_end = (guest_pc & kGuestPageMask) + kGuestPageSize;
    uint32_t exc_code = 0;
    if (!a64jit_vm_check_exec(guest_pc, &page_end, &exc_code)) {
        return nullptr;
    }
    return a64jit_codecache_get_or_compile_checked(ts, guest_pc, page_end, nullptr);
}

void a64jit_codecache_patch_chain(void* patch_site, BlockEntry* target) {
    if (!patch_site || !target) return;
    uint32_t b_insn = 0;
    if (!encode_arm64_b(patch_site, target->host_direct_entry(), &b_insn)) {
        promote_cross_slab_stub(patch_site);
        return;
    }

    std::lock_guard<std::mutex> lock(g_cc_mutex);
    if (!target->valid) return;
    if (valid_table_lookup_lockfree(target->guest_pc) != target) return;
    patch_single_site_locked(patch_site, target);
}

void a64jit_codecache_invalidate_range(uint64_t addr, size_t size) {
    if (size == 0) return;
    /* Bump seq unconditionally so concurrent unlocked translations never publish stale guest bytes */
    g_invalidation_seq.fetch_add(1, std::memory_order_release);
    if (!g_has_any_blocks.load(std::memory_order_acquire)) return;

    const uint64_t inv_start  = addr;
    const uint64_t inv_end    = (addr + size > addr) ? (addr + size) : UINT64_MAX;
    const uint64_t page_start = inv_start & kGuestPageMask;
    uint64_t page_end         = (inv_end + kGuestPageSize - 1ULL) & kGuestPageMask;
    if (page_end < page_start) page_end = UINT64_MAX;

    std::lock_guard<std::mutex> lock(g_cc_mutex);
    /* Permanently taint any registered shared image pages overlapping an invalidated range
     * so per-process runtime hooks (e.g. Edge msedge_elf.dll ntdll hooks) can never be saved
     * into the global cross-process .jitcache even after VirtualProtect restores RX. */
    mark_registered_images_dirty_locked(inv_start, inv_end);
    if (g_page_to_blocks.live == 0 && !g_has_lazy_image_pages) return;

    static thread_local std::vector<CodeBlockNode*> affected;
    affected.clear();

    if (g_page_to_blocks.live > 0) {
        const uint64_t num_pages = (page_end - page_start) >> kGuestPageShift;
        if (num_pages <= g_page_to_blocks.cap) {
            for (uint64_t p = page_start; p < page_end; p += kGuestPageSize) {
                if (auto* slot = g_page_to_blocks.find_slot(p)) {
                    invalidate_page_slot_locked(slot, inv_start, inv_end, affected);
                }
                if (p + kGuestPageSize < p) break;
            }
        } else {
            /* Huge range (e.g. multi-hundred-MB VirtualFree): iterate occupied page table slots instead */
            for (uint32_t i = 0; i < g_page_to_blocks.cap; ++i) {
                auto& slot = g_page_to_blocks.slots[i];
                if (slot.key > 1ULL && slot.key >= page_start && slot.key < page_end) {
                    invalidate_page_slot_locked(&slot, inv_start, inv_end, affected);
                }
            }
        }
    }
    if (g_has_lazy_image_pages) {
        invalidate_lazy_image_pages_locked(inv_start, inv_end, affected);
    }

    if (!affected.empty()) {
        /* Lazily materialize any prepatched intra-image chains for affected .jitcache images */
        materialize_lazy_incoming_for_range_locked(inv_start, inv_end);

        static thread_local std::vector<uint64_t> inv_pcs;
        inv_pcs.clear();
        {
            JitWriteGuard write_guard;
            for (CodeBlockNode* node : affected) {
                inv_pcs.push_back(node->blk.guest_pc);
                valid_table_erase_locked(node->blk.guest_pc, &node->blk);
                unlink_incoming_chains_writable(node->blk.guest_pc);
                for (SubBlockNode* sub = node->sub_head; sub != nullptr; sub = sub->next) {
                    inv_pcs.push_back(sub->blk.guest_pc);
                    std::atomic_ref<uint32_t>(sub->blk.valid).store(0u, std::memory_order_release);
                    valid_table_erase_locked(sub->blk.guest_pc, &sub->blk);
                    unlink_incoming_chains_writable(sub->blk.guest_pc);
                }
            }
        }
        g_a64jit_stats.blocks_invalidated.fetch_add(affected.size(), std::memory_order_relaxed);

        /* Bump invalidation seq AGAIN inside g_cc_mutex AFTER ValidTable erase & chain unlink
         * so any concurrent lock-free pre-patch that observed a now-erased target is guaranteed
         * to see inv_seq != inv_seq_before when it acquires g_cc_mutex! */
        g_invalidation_seq.fetch_add(1, std::memory_order_release);

        /* O(affected) exact-slot IBTC clear across all threads (avoids 65,536*N full scan!) */
        a64jit_runtime_invalidate_ibtc_pcs_all(inv_pcs.data(), inv_pcs.size());
    }
}

void a64jit_codecache_flush_all(void) {
    std::lock_guard<std::mutex> lock(g_cc_mutex);
    g_invalidation_seq.fetch_add(1, std::memory_order_release);

    ValidTable* old_tbl = g_a64jit_valid_table.load(std::memory_order_relaxed);
    if (old_tbl && old_tbl->live > 0) {
        materialize_all_lazy_incoming_locked();
        JitWriteGuard write_guard;
        for (uint32_t i = 0; i < old_tbl->cap; ++i) {
            BlockEntry* blk = old_tbl->slots[i].val.load(std::memory_order_relaxed);
            if (blk && blk->valid) {
                std::atomic_ref<uint32_t>(blk->valid).store(0u, std::memory_order_release);
                g_a64jit_stats.blocks_invalidated.fetch_add(1, std::memory_order_relaxed);
            }
        }
        if (g_incoming_chains.slots) {
            for (uint32_t i = 0; i < g_incoming_chains.cap; ++i) {
                if (g_incoming_chains.slots[i].key <= 1ULL) continue;
                for (ChainRecord* rec = g_incoming_chains.slots[i].val; rec != nullptr; rec = rec->next_incoming) {
                    if (rec->patched) {
                        std::atomic_ref<uint32_t>(*reinterpret_cast<uint32_t*>(rec->patch_site))
                            .store(rec->original_insn, std::memory_order_release);
                        sys_icache_invalidate(rec->patch_site, sizeof(uint32_t));
                        rec->patched = 0u;
                    }
                }
            }
        }

        /* Swap in a fresh empty ValidTable so concurrent lock-free readers never see torn clears */
        if (ValidTable* fresh = alloc_valid_table(1u << 17)) {
            g_retired_valid_tables.push_back(old_tbl);
            g_a64jit_valid_table.store(fresh, std::memory_order_release);
        } else {
            for (uint32_t i = 0; i < old_tbl->cap; ++i) {
                old_tbl->slots[i].val.store(nullptr, std::memory_order_release);
            }
            old_tbl->live = 0;
        }
    }

    g_page_to_blocks.clear();
    g_incoming_chains.clear();

    a64jit_runtime_flush_ibtc_all();
}

/* =========================================================================
 * Lock-free Async-Signal-Safe Host-PC -> Guest-PC Reverse Lookup
 * ========================================================================= */

bool a64jit_codecache_is_jit_pc(uint64_t host_pc) {
    uint32_t count = g_slab_count.load(std::memory_order_acquire);
    for (uint32_t i = 0; i < count; ++i) {
        uintptr_t start = reinterpret_cast<uintptr_t>(g_slabs[i].base);
        uintptr_t end   = start + g_slabs[i].size;
        if (host_pc >= start && host_pc < end) {
            return true;
        }
    }
    return false;
}

bool a64jit_codecache_lookup_host_pc(uint64_t host_pc,
                                     BlockEntry** out_block,
                                     uint64_t* out_guest_pc,
                                     PcMapEntry* out_pcmap) {
    uint32_t slab_count = g_slab_count.load(std::memory_order_acquire);
    const CodeSlab* slab = nullptr;
    for (uint32_t i = 0; i < slab_count; ++i) {
        uintptr_t start = reinterpret_cast<uintptr_t>(g_slabs[i].base);
        uintptr_t end   = start + g_slabs[i].size;
        if (host_pc >= start && host_pc < end) {
            slab = &g_slabs[i];
            break;
        }
    }
    if (!slab) return false;

    /* O(1) sub-slab bucket lookup, then binary search strictly sorted bucket->blocks */
    const uint32_t b_idx = static_cast<uint32_t>((host_pc - reinterpret_cast<uintptr_t>(slab->base)) >> kBucketShift);
    if (b_idx >= kBucketsPerSlab) return false;
    const CodeBucket* bucket = slab->bucket_of[b_idx].load(std::memory_order_acquire);
    if (!bucket) return false;

    uint32_t n = bucket->block_count.load(std::memory_order_acquire);
    if (n == 0) return false;

    /* Binary search for largest block with host_code <= host_pc */
    uint32_t lo = 0;
    uint32_t hi = n;
    while (lo < hi) {
        uint32_t mid = lo + ((hi - lo) >> 1);
        uintptr_t b_start = reinterpret_cast<uintptr_t>(bucket->blocks[mid]->host_code);
        if (b_start <= host_pc) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (lo == 0) return false;

    BlockEntry* blk = bucket->blocks[lo - 1];
    uintptr_t b_start = reinterpret_cast<uintptr_t>(blk->host_code);
    uintptr_t b_end   = b_start + blk->host_size;
    if (host_pc < b_start || host_pc >= b_end) {
        return false;
    }

    uint32_t host_off = static_cast<uint32_t>(host_pc - b_start);
    PcMapEntry found{};
    found.host_off   = 0;
    found.guest_off  = 0;
    found.spill_reg0 = 0xFF;
    found.spill_reg1 = 0xFF;
    found.flags      = A64JIT_PCMAP_NONE;

    if (blk->pc_map && blk->pc_map_count > 0) {
        /* Binary search for largest pc_map[i].host_off <= host_off */
        uint32_t mlo = 0;
        uint32_t mhi = blk->pc_map_count;
        while (mlo < mhi) {
            uint32_t mid = mlo + ((mhi - mlo) >> 1);
            if (blk->pc_map[mid].host_off <= host_off) {
                mlo = mid + 1;
            } else {
                mhi = mid;
            }
        }
        if (mlo > 0) {
            found = blk->pc_map[mlo - 1];
        } else {
            found = blk->pc_map[0];
        }
    }

    if (out_block)    *out_block    = blk;
    /* Interpret guest_off as signed int32_t to support backward intra-page superblock edges */
    if (out_guest_pc) {
        *out_guest_pc = static_cast<uint64_t>(
            static_cast<int64_t>(blk->guest_pc) +
            static_cast<int64_t>(static_cast<int32_t>(found.guest_off)));
    }
    if (out_pcmap)    *out_pcmap    = found;
    return true;
}

/* =========================================================================
 * Per-Thread IBTC Management
 * ========================================================================= */

void a64jit_ibtc_init(ThreadState* ts) {
    if (!ts) return;
    size_t bytes = static_cast<size_t>(A64JIT_IBTC_ENTRIES) * sizeof(IbtcEntry);
    void* mem = mmap(nullptr, bytes,
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANON,
                     -1, 0);
    if (mem == MAP_FAILED) {
        ts->ibtc_table = nullptr;
        ts->ibtc_mask  = 0;
        return;
    }
    ts->ibtc_table = static_cast<IbtcEntry*>(mem);
    ts->ibtc_mask  = A64JIT_IBTC_MASK;
}

void a64jit_ibtc_destroy(ThreadState* ts) {
    if (!ts || !ts->ibtc_table) return;
    size_t bytes = static_cast<size_t>(A64JIT_IBTC_ENTRIES) * sizeof(IbtcEntry);
    munmap(ts->ibtc_table, bytes);
    ts->ibtc_table = nullptr;
    ts->ibtc_mask  = 0;
}

void a64jit_ibtc_insert(ThreadState* ts, uint64_t guest_pc, void* host_indirect_entry) {
    if (!ts || !ts->ibtc_table || guest_pc == 0 || !host_indirect_entry) return;
    uint64_t idx = ((guest_pc >> 2) ^ (guest_pc >> 16)) & ts->ibtc_mask;
    IbtcEntry& e = ts->ibtc_table[idx];

    /* Publish host_indirect_entry BEFORE guest_pc so concurrent invalidation
     * (which only zeroes guest_pc) can never cause a torn or NULL target. */
    std::atomic_ref<uint64_t>(e.guest_pc).store(0, std::memory_order_relaxed);
    std::atomic_ref<uint64_t>(e.host_indirect_entry)
        .store(reinterpret_cast<uint64_t>(host_indirect_entry), std::memory_order_release);
    std::atomic_ref<uint64_t>(e.guest_pc).store(guest_pc, std::memory_order_release);
}

/* =========================================================================
 * Stage 3: Cross-Process Persistent Per-Image .jitcache (MEM_IMAGE RO .text)
 *
 * Persists pre-translated superblocks + PcMaps + SubEntries + pre-patched
 * intra-image direct branch chains alongside POCKETNT_SHARED_IMAGES so
 * multi-spawn compilers (rustc/ripgrep, clang++, dotnet/MSBuild/csc, Edge)
 * bulk-load read-only PE .text translations in ONE memcpy + ONE icache flush.
 * ========================================================================= */
namespace {

constexpr char     kJitCacheMagic[8]      = {'A', '6', '4', 'J', 'I', 'T', 'C', '4'};
constexpr uint64_t kJitCacheTrailerMagic  = 0x344354494A343641ULL; /* "A64JITC4" LE */
constexpr uint32_t kJitCacheVersion       = 4u; /* v4: permanent dirty-page tainting prevents runtime DLL hooks poisoning .jitcache */
constexpr uint32_t kJitCacheMinSaveBlocks = 64u;
constexpr uint32_t kJitCacheMinGrowDelta  = 32u;
constexpr uint32_t kJitCacheMaxCodeBytes  = 64u * 1024u * 1024u; /* < 128 MiB slab & b imm26 range */
constexpr uint32_t kJitCacheMaxBlocks     = 512u * 1024u;
constexpr uint32_t kJitCacheMaxSubs       = 1024u * 1024u;
constexpr uint32_t kJitCacheMaxPcMaps     = 4u * 1024u * 1024u;
constexpr uint32_t kJitCacheMaxChains     = 2u * 1024u * 1024u;

struct JitCacheHeader {
    char                  magic[8];
    uint32_t              version;
    uint32_t              header_size;
    uint8_t               exe_uuid[16];
    a64jit_image_origin_t origin;
    uint64_t              canonical_base_va;
    uint64_t              image_span_bytes;
    uint64_t              kusd_host_va;
    uint64_t              wow32_base;
    uint32_t              ts_tsd_offset;
    uint32_t              ctr_el0_value;
    uint32_t              ibtc_bits;
    uint32_t              block_direct_off;
    uint32_t              num_blocks;
    uint32_t              num_subs;
    uint32_t              num_pcmaps;
    uint32_t              num_chains;
    uint32_t              code_bytes;
    uint32_t              flags;
};

struct SavedBlock {
    uint64_t guest_pc;
    uint64_t min_guest_pc;
    uint64_t max_guest_pc_end;
    uint32_t guest_size;
    uint32_t host_off;
    uint32_t host_size;
    uint32_t pcmap_first;
    uint32_t pcmap_count;
    uint32_t sub_first;
    uint32_t sub_count;
    uint32_t reserved;
};

struct SavedSub {
    uint64_t guest_pc;
    uint32_t host_off;
    uint32_t host_size;
};

struct SavedChain {
    uint64_t target_guest_pc;
    uint32_t patch_off;
    uint32_t original_insn;
    uint32_t source_blk_idx;
    uint32_t prepatched;
};

struct RegisteredImage {
    std::string           cache_path;
    uint64_t              base_va{0};
    uint64_t              end_va{0};
    a64jit_image_origin_t origin{};
    uint32_t              loaded_blocks{0};
    CodeBlockNode*        bulk_nodes{nullptr};
    uint32_t              bulk_count{0};
    uint8_t*              bulk_host_base{nullptr};
    const SavedChain*     saved_chains{nullptr};
    uint32_t              saved_chains_count{0};
    uint32_t              saved_cross_count{0};
    void*                 file_mapping{nullptr};
    size_t                file_mapping_size{0};
    bool                  lazy_incoming_pending{false};
    bool                  lazy_pages_pending{false};
    bool                  unmapped{false};
    std::vector<uint64_t> dirty_pages; /* 1 bit per 4 KiB page: ever writable or invalidated in this process */
};

std::vector<RegisteredImage> g_registered_images;
std::atomic<bool>            g_has_registered_images{false};

void mark_registered_images_dirty_locked(uint64_t start, uint64_t end) {
    if (g_registered_images.empty() || end <= start) return;
    const uint64_t p_start = start & kGuestPageMask;
    uint64_t       p_end   = (end + kGuestPageSize - 1ULL) & kGuestPageMask;
    if (p_end < p_start) p_end = UINT64_MAX;
    for (auto& img : g_registered_images) {
        if (img.unmapped || img.base_va >= p_end || p_start >= img.end_va) continue;
        const uint64_t lo = (p_start > img.base_va) ? p_start : img.base_va;
        const uint64_t hi = (p_end < img.end_va) ? p_end : img.end_va;
        const size_t first_idx = static_cast<size_t>((lo - img.base_va) >> kGuestPageShift);
        const size_t last_idx  = static_cast<size_t>((hi - 1ULL - img.base_va) >> kGuestPageShift);
        const size_t need_words = (last_idx >> 6) + 1u;
        if (img.dirty_pages.size() < need_words) {
            img.dirty_pages.resize(need_words, 0ULL);
        }
        for (size_t idx = first_idx; idx <= last_idx; ++idx) {
            img.dirty_pages[idx >> 6] |= (1ULL << (idx & 63u));
        }
    }
}

inline bool image_page_is_dirty(const RegisteredImage& img, uint64_t page_va) noexcept {
    if (img.dirty_pages.empty() || page_va < img.base_va || page_va >= img.end_va) return false;
    const size_t idx  = static_cast<size_t>((page_va - img.base_va) >> kGuestPageShift);
    const size_t word = idx >> 6;
    if (word >= img.dirty_pages.size()) return false;
    return (img.dirty_pages[word] & (1ULL << (idx & 63u))) != 0ULL;
}

void invalidate_lazy_image_pages_locked(uint64_t inv_start,
                                        uint64_t inv_end,
                                        std::vector<CodeBlockNode*>& affected) {
    for (auto& img : g_registered_images) {
        if (!img.lazy_pages_pending || !img.bulk_nodes || img.bulk_count == 0) continue;
        if (img.base_va >= inv_end || inv_start >= img.end_va) continue;
        for (uint32_t i = 0; i < img.bulk_count; ++i) {
            CodeBlockNode* node = &img.bulk_nodes[i];
            if (!node->blk.valid) continue;
            if (node->min_guest_pc < inv_end && inv_start < node->max_guest_pc_end) {
                if (std::atomic_ref<uint32_t>(node->blk.valid).exchange(0u, std::memory_order_acq_rel) != 0u) {
                    affected.push_back(node);
                }
            }
        }
    }
}

void materialize_image_incoming_locked(RegisteredImage& img) {
    if (!img.lazy_incoming_pending || !img.bulk_nodes || img.bulk_count == 0) {
        img.lazy_incoming_pending = false;
        return;
    }
    img.lazy_incoming_pending = false;
    if (!img.saved_chains || img.saved_chains_count <= img.saved_cross_count || !img.bulk_host_base) return;

    const uint32_t pre_start = img.saved_cross_count;
    const uint32_t pre_count = img.saved_chains_count - pre_start;
    ChainRecord* chains = g_chain_arena.alloc(pre_count);
    if (!chains) return;
    g_incoming_chains.reserve_additional(pre_count);

    uint32_t ci = 0;
    for (uint32_t i = pre_start; i < img.saved_chains_count; ++i) {
        const auto& sc = img.saved_chains[i];
        if (!sc.prepatched || sc.source_blk_idx >= img.bulk_count) continue;
        CodeBlockNode& src_node = img.bulk_nodes[sc.source_blk_idx];
        ChainRecord& rec = chains[ci++];
        rec.patch_site      = img.bulk_host_base + sc.patch_off;
        rec.original_insn   = sc.original_insn;
        rec.patched         = 1u;
        rec.in_incoming     = 1u;
        rec.source_block    = &src_node.blk;
        rec.target_guest_pc = sc.target_guest_pc;
        rec.next_incoming   = nullptr;
        rec.next_outgoing   = src_node.out_chains;
        src_node.out_chains = &rec;

        if (ChainRecord** islot = g_incoming_chains.get_or_insert_ptr(sc.target_guest_pc)) {
            rec.next_incoming = *islot;
            *islot = &rec;
        }
    }
}

void materialize_lazy_incoming_for_range_locked(uint64_t start, uint64_t end) {
    for (auto& img : g_registered_images) {
        if (img.lazy_incoming_pending && img.base_va < end && start < img.end_va) {
            materialize_image_incoming_locked(img);
        }
    }
}

void materialize_all_lazy_incoming_locked() {
    for (auto& img : g_registered_images) {
        if (img.lazy_incoming_pending) {
            materialize_image_incoming_locked(img);
        }
        img.lazy_pages_pending = false;
    }
    g_has_lazy_image_pages = false;
}

inline bool jit_cache_enabled() noexcept {
    static int cached = -1;
    if (cached < 0) {
        const char* e = std::getenv("POCKETNT_JIT_CACHE");
        cached = (e && e[0] == '0' && e[1] == '\0') ? 0 : 1;
    }
    return cached != 0;
}

/* Extract Mach-O LC_UUID of the running host binary so any rebuild auto-invalidates caches */
const uint8_t* get_host_exe_uuid() noexcept {
    static uint8_t uuid[16]{};
    static bool initialized = false;
    if (initialized) return uuid;
    initialized = true;

    const struct mach_header* mh = _dyld_get_image_header(0);
    if (mh && mh->magic == MH_MAGIC_64) {
        const auto* mh64 = reinterpret_cast<const struct mach_header_64*>(mh);
        const uint8_t* cmd_ptr = reinterpret_cast<const uint8_t*>(mh64 + 1);
        for (uint32_t i = 0; i < mh64->ncmds; ++i) {
            const auto* lc = reinterpret_cast<const struct load_command*>(cmd_ptr);
            if (lc->cmdsize < sizeof(struct load_command)) break;
            if (lc->cmd == LC_UUID && lc->cmdsize >= sizeof(struct uuid_command)) {
                const auto* uc = reinterpret_cast<const struct uuid_command*>(lc);
                std::memcpy(uuid, uc->uuid, 16);
                return uuid;
            }
            cmd_ptr += lc->cmdsize;
        }
    }
    /* Fallback if LC_UUID stripped: FNV-1a of build timestamp */
    const char* stamp = __DATE__ " " __TIME__;
    uint64_t h1 = 0xCBF29CE484222325ULL, h2 = 0x84222325CBF29CE4ULL;
    for (const char* p = stamp; *p; ++p) {
        h1 = (h1 ^ static_cast<uint8_t>(*p)) * 0x100000001B3ULL;
        h2 = (h2 ^ static_cast<uint8_t>(*p + 31)) * 0x100000001B3ULL;
    }
    std::memcpy(uuid, &h1, 8);
    std::memcpy(uuid + 8, &h2, 8);
    return uuid;
}

bool jit_cache_header_matches(const JitCacheHeader& hdr,
                              uint64_t base_va,
                              uint64_t span_bytes,
                              const a64jit_image_origin_t& origin,
                              uint64_t kusd_va) noexcept {
    if (std::memcmp(hdr.magic, kJitCacheMagic, 8) != 0) return false;
    if (hdr.version != kJitCacheVersion || hdr.header_size != sizeof(JitCacheHeader)) return false;
    if (std::memcmp(hdr.exe_uuid, get_host_exe_uuid(), 16) != 0) return false;
    if (std::memcmp(&hdr.origin, &origin, sizeof(origin)) != 0) return false;
    if (hdr.canonical_base_va != base_va || hdr.image_span_bytes != span_bytes) return false;
    if (hdr.kusd_host_va != kusd_va || hdr.wow32_base != 0ULL) return false;
    if (hdr.ts_tsd_offset != g_ts_tsd_offset || hdr.ctr_el0_value != g_synthetic_ctr_el0) return false;
    if (hdr.ibtc_bits != A64JIT_IBTC_BITS || hdr.block_direct_off != A64JIT_BLOCK_DIRECT_OFFSET) return false;
    if (hdr.num_blocks == 0 || hdr.num_blocks > kJitCacheMaxBlocks) return false;
    if (hdr.num_subs > kJitCacheMaxSubs || hdr.num_pcmaps > kJitCacheMaxPcMaps) return false;
    if (hdr.num_chains > kJitCacheMaxChains || hdr.flags > hdr.num_chains) return false;
    if (hdr.code_bytes == 0 || (hdr.code_bytes & 15u) != 0u || hdr.code_bytes > kJitCacheMaxCodeBytes) return false;
    return true;
}

struct JitCacheSectionOffsets {
    uint64_t blocks_off;
    uint64_t subs_off;
    uint64_t pcmaps_off;
    uint64_t chains_off;
    uint64_t code_off;
    uint64_t trailer_off;
    uint64_t total_size;
};

JitCacheSectionOffsets compute_jitcache_offsets(uint32_t num_blocks,
                                                uint32_t num_subs,
                                                uint32_t num_pcmaps,
                                                uint32_t num_chains,
                                                uint32_t code_bytes) noexcept {
    JitCacheSectionOffsets o{};
    o.blocks_off  = (sizeof(JitCacheHeader) + 15ULL) & ~15ULL;
    o.subs_off    = o.blocks_off + static_cast<uint64_t>(num_blocks) * sizeof(SavedBlock);
    o.pcmaps_off  = o.subs_off   + static_cast<uint64_t>(num_subs)   * sizeof(SavedSub);
    o.chains_off  = o.pcmaps_off + static_cast<uint64_t>(num_pcmaps) * sizeof(PcMapEntry);
    o.code_off    = ((o.chains_off + static_cast<uint64_t>(num_chains) * sizeof(SavedChain)) + 15ULL) & ~15ULL;
    o.trailer_off = o.code_off   + static_cast<uint64_t>(code_bytes);
    o.total_size  = o.trailer_off + sizeof(uint64_t);
    return o;
}

bool write_all_fd(int fd, const uint8_t* data, size_t len) noexcept {
    size_t done = 0;
    while (done < len) {
        ssize_t n = ::write(fd, data + done, len - done);
        if (n > 0) {
            done += static_cast<size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return false;
        }
    }
    return true;
}

inline uint64_t monotonic_us() noexcept {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000ULL + static_cast<uint64_t>(ts.tv_nsec) / 1000ULL;
}

struct RegisteredImage;
void materialize_image_incoming_locked(RegisteredImage& img);

} // namespace

void a64jit_codecache_note_dirty_range(uint64_t addr, size_t size) {
    if (size == 0 || !g_has_registered_images.load(std::memory_order_acquire)) return;
    const uint64_t d_start = addr;
    const uint64_t d_end   = (addr + size > addr) ? (addr + size) : UINT64_MAX;
    std::lock_guard<std::mutex> lock(g_cc_mutex);
    mark_registered_images_dirty_locked(d_start, d_end);
}

void a64jit_codecache_note_unmap(uint64_t addr, size_t size) {
    if (size == 0) return;
    const uint64_t u_start = addr;
    const uint64_t u_end   = (addr + size > addr) ? (addr + size) : UINT64_MAX;
    std::lock_guard<std::mutex> lock(g_cc_mutex);
    for (auto& img : g_registered_images) {
        if (!img.unmapped && img.base_va < u_end && u_start < img.end_va) {
            img.unmapped = true;
        }
    }
}

extern "C" int a64jit_image_register_and_load(const char* cache_path,
                                              uint64_t base_va,
                                              uint64_t size,
                                              const a64jit_image_origin_t* origin) {
    if (!jit_cache_enabled() || !cache_path || !*cache_path || !origin || size == 0) return -1;
    if (g_wow32_base.load(std::memory_order_acquire) != 0ULL) return -1;
    const uint64_t kusd_va = reinterpret_cast<uint64_t>(g_kusd_rw.load(std::memory_order_acquire));
    if (kusd_va == 0ULL || g_ts_tsd_offset == 0u) return -1;
    const uint64_t end_va = base_va + size;
    if (end_va <= base_va) return -1;

    const uint64_t t_load_start = monotonic_us();

    /* 1. Open, mmap, and fully validate .jitcache OUTSIDE g_cc_mutex */
    void*  mapped      = nullptr;
    size_t mapped_size = 0;
    JitCacheHeader hdr{};
    JitCacheSectionOffsets offs{};
    bool file_valid = false;

    int fd = ::open(cache_path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        struct stat sb{};
        if (fstat(fd, &sb) == 0 && sb.st_size >= static_cast<off_t>(sizeof(JitCacheHeader) + sizeof(uint64_t))) {
            mapped_size = static_cast<size_t>(sb.st_size);
            void* p = mmap(nullptr, mapped_size, PROT_READ, MAP_PRIVATE, fd, 0);
            if (p != MAP_FAILED) {
                mapped = p;
                std::memcpy(&hdr, mapped, sizeof(hdr));
                if (jit_cache_header_matches(hdr, base_va, size, *origin, kusd_va)) {
                    offs = compute_jitcache_offsets(hdr.num_blocks, hdr.num_subs,
                                                    hdr.num_pcmaps, hdr.num_chains, hdr.code_bytes);
                    if (offs.total_size == mapped_size) {
                        uint64_t trailer = 0;
                        std::memcpy(&trailer, static_cast<const uint8_t*>(mapped) + offs.trailer_off, sizeof(trailer));
                        if (trailer == kJitCacheTrailerMagic) {
                            /* v2 fast validation: header + LC_UUID + Origin + exact size + trailer
                             * (written atomically via mkstemp+rename). Validate only cross-chains
                             * [0..num_cross_chains) so 6+ MiB of prepatched intra-image chains
                             * never even fault in from disk on warm loads! */
                            const auto* base_p = static_cast<const uint8_t*>(mapped);
                            const auto* schs   = reinterpret_cast<const SavedChain*>(base_p + offs.chains_off);
                            const uint32_t cross_n = hdr.flags;
                            bool ok = true;
                            for (uint32_t i = 0; i < cross_n && ok; ++i) {
                                const auto& c = schs[i];
                                if (c.source_blk_idx >= hdr.num_blocks) ok = false;
                                if ((c.patch_off & 3u) != 0u || static_cast<uint64_t>(c.patch_off) + 4ULL > hdr.code_bytes) ok = false;
                            }
                            file_valid = ok;
                        }
                    }
                }
            }
        }
        ::close(fd);
    }

    int loaded_count = 0;
    {
        std::lock_guard<std::mutex> lock(g_cc_mutex);
        if (!ensure_init_locked()) {
            if (mapped) munmap(mapped, mapped_size);
            return -1;
        }

        /* Check for active overlapping registration */
        for (const auto& img : g_registered_images) {
            if (!img.unmapped && img.base_va < end_va && base_va < img.end_va) {
                if (mapped) munmap(mapped, mapped_size);
                return 0;
            }
        }

        RegisteredImage reg{};
        reg.cache_path    = cache_path;
        reg.base_va       = base_va;
        reg.end_va        = end_va;
        reg.origin        = *origin;
        reg.loaded_blocks = 0;
        reg.unmapped      = false;

        bool keep_file_mapping = false;
        if (file_valid && mapped) {
            const auto* base_p  = static_cast<const uint8_t*>(mapped);
            const auto* sblks   = reinterpret_cast<const SavedBlock*>(base_p + offs.blocks_off);
            const auto* ssubs   = reinterpret_cast<const SavedSub*>(base_p + offs.subs_off);
            const auto* spcmaps = reinterpret_cast<const PcMapEntry*>(base_p + offs.pcmaps_off);
            const auto* schs    = reinterpret_cast<const SavedChain*>(base_p + offs.chains_off);
            const uint8_t* fcode = base_p + offs.code_off;

            /* v2: cross-image chains are strictly packed in [0..hdr.flags); prepatched intra-image
             * chains [hdr.flags..hdr.num_chains) stay cold in RO mmap until SMC/resave! */
            const uint32_t cross_chains = hdr.flags;
            const bool has_lazy_prepatched = (hdr.num_chains > cross_chains);

            const uint32_t need_slots = static_cast<uint32_t>((hdr.code_bytes + kBucketBytes - 1ULL) >> kBucketShift);
            CodeBucket* bulk = alloc_bucket_locked(need_slots, hdr.num_blocks);
            uint8_t* host_base = bulk ? bulk->base : nullptr;
            if (bulk) bulk->used = hdr.code_bytes;
            CodeBlockNode* nodes  = host_base ? g_block_arena.alloc(hdr.num_blocks) : nullptr;
            SubBlockNode*  snodes = (nodes && hdr.num_subs)   ? g_sub_arena.alloc(hdr.num_subs)     : nullptr;
            ChainRecord*   chains = (nodes && cross_chains)   ? g_chain_arena.alloc(cross_chains)   : nullptr;

            const bool alloc_ok = host_base && bulk && nodes &&
                                  (hdr.num_subs == 0 || snodes) &&
                                  (cross_chains == 0 || chains);
            if (alloc_ok) {
                /* Zero-copy PcMap: point directly into read-only shared file-backed mmap! */
                auto* pcmaps = const_cast<PcMapEntry*>(spcmaps);
                valid_table_reserve_locked(hdr.num_blocks + hdr.num_subs);

                for (uint32_t i = 0; i < hdr.num_blocks; ++i) {
                    const auto& sb = sblks[i];
                    CodeBlockNode& n = nodes[i];
                    n.blk.guest_pc     = sb.guest_pc;
                    n.blk.guest_size   = sb.guest_size;
                    n.blk.host_size    = sb.host_size;
                    n.blk.host_code    = host_base + sb.host_off;
                    n.blk.pc_map       = sb.pcmap_count ? (pcmaps + sb.pcmap_first) : nullptr;
                    n.blk.pc_map_count = sb.pcmap_count;
                    n.blk.valid        = 1u;
                    n.min_guest_pc     = sb.min_guest_pc;
                    n.max_guest_pc_end = sb.max_guest_pc_end;

                    SubBlockNode* head = nullptr;
                    for (uint32_t j = 0; j < sb.sub_count; ++j) {
                        const uint32_t sidx = sb.sub_first + j;
                        const auto& ss = ssubs[sidx];
                        SubBlockNode& sn = snodes[sidx];
                        sn.blk.guest_pc  = ss.guest_pc;
                        sn.blk.host_size = ss.host_size;
                        sn.blk.host_code = host_base + ss.host_off;
                        sn.blk.valid     = 1u;
                        sn.next          = head;
                        head             = &sn;
                    }
                    n.sub_head      = head;
                    bulk->blocks[i] = &n.blk;
                }
                bulk->block_count.store(hdr.num_blocks, std::memory_order_release);

                /* SINGLE JitWriteGuard: bulk memcpy + cross-image eager chain patch + ONE icache flush. */
                const bool had_prior_incoming = (g_incoming_chains.live > 0);
                if (cross_chains > 0) g_incoming_chains.reserve_additional(cross_chains);
                {
                    JitWriteGuard write_guard;
                    std::memcpy(host_base, fcode, hdr.code_bytes);

                    for (uint32_t i = 0; i < cross_chains; ++i) {
                        const auto& sc = schs[i];
                        CodeBlockNode& src_node = nodes[sc.source_blk_idx];
                        ChainRecord& rec = chains[i];
                        rec.patch_site      = host_base + sc.patch_off;
                        rec.original_insn   = sc.original_insn;
                        rec.patched         = 0u;
                        rec.in_incoming     = 1u;
                        rec.source_block    = &src_node.blk;
                        rec.target_guest_pc = sc.target_guest_pc;
                        rec.next_incoming   = nullptr;
                        rec.next_outgoing   = src_node.out_chains;
                        src_node.out_chains = &rec;

                        if (ChainRecord** islot = g_incoming_chains.get_or_insert_ptr(sc.target_guest_pc)) {
                            rec.next_incoming = *islot;
                            *islot = &rec;
                        }
                        if (BlockEntry* target_blk = valid_table_lookup_lockfree(sc.target_guest_pc)) {
                            uint32_t b_insn = 0;
                            if (encode_arm64_b(rec.patch_site, target_blk->host_direct_entry(), &b_insn)) {
                                std::atomic_ref<uint32_t>(*reinterpret_cast<uint32_t*>(rec.patch_site))
                                    .store(b_insn, std::memory_order_release);
                                rec.patched = 1u;
                                g_a64jit_stats.chain_patches.fetch_add(1, std::memory_order_relaxed);
                            }
                        }
                    }

                    sys_icache_invalidate(host_base, hdr.code_bytes);

                    /* Eagerly connect any previously-loaded DLL blocks jumping into this image */
                    if (had_prior_incoming) {
                        for (uint32_t i = 0; i < hdr.num_blocks; ++i) {
                            patch_incoming_chains_writable(&nodes[i].blk);
                            for (SubBlockNode* s = nodes[i].sub_head; s != nullptr; s = s->next) {
                                patch_incoming_chains_writable(&s->blk);
                            }
                        }
                    }
                }

                /* Publish into lock-free ValidTable via two flat 16-ahead software-prefetched loops
                 * (blocks, then compact SubBlockNodes); SKIP per-block g_page_to_blocks! */
                ValidTable* vtbl = g_a64jit_valid_table.load(std::memory_order_relaxed);
                const uint32_t vmask = vtbl->mask;
                for (uint32_t i = 0; i < hdr.num_blocks; ++i) {
                    if (i + 16u < hdr.num_blocks) {
                        __builtin_prefetch(&vtbl->slots[hash_u64(sblks[i + 16u].guest_pc) & vmask], 1, 1);
                    }
                    CodeBlockNode& n = nodes[i];
                    if (!valid_table_insert_if_absent_locked(vtbl, n.blk.guest_pc, &n.blk)) {
                        n.blk.valid = 0u;
                        for (SubBlockNode* s = n.sub_head; s != nullptr; s = s->next) {
                            s->blk.valid = 0u;
                        }
                    }
                }
                for (uint32_t k = 0; k < hdr.num_subs; ++k) {
                    if (k + 16u < hdr.num_subs) {
                        __builtin_prefetch(&vtbl->slots[hash_u64(ssubs[k + 16u].guest_pc) & vmask], 1, 1);
                    }
                    SubBlockNode& sn = snodes[k];
                    if (!sn.blk.valid) continue;
                    if (!valid_table_insert_if_absent_locked(vtbl, sn.blk.guest_pc, &sn.blk)) {
                        sn.blk.valid = 0u;
                    }
                }

                if (!g_has_any_blocks.load(std::memory_order_relaxed)) {
                    g_has_any_blocks.store(true, std::memory_order_release);
                }
                g_has_lazy_image_pages    = true;
                reg.loaded_blocks         = hdr.num_blocks;
                reg.bulk_nodes            = nodes;
                reg.bulk_count            = hdr.num_blocks;
                reg.bulk_host_base        = host_base;
                reg.saved_chains          = schs;
                reg.saved_chains_count    = hdr.num_chains;
                reg.saved_cross_count     = cross_chains;
                reg.file_mapping          = mapped;
                reg.file_mapping_size     = mapped_size;
                reg.lazy_incoming_pending = has_lazy_prepatched;
                reg.lazy_pages_pending    = true;
                keep_file_mapping         = true;
                loaded_count = static_cast<int>(hdr.num_blocks);
                g_a64jit_stats.cache_blocks_loaded.fetch_add(hdr.num_blocks, std::memory_order_relaxed);
                g_a64jit_stats.cache_load_us.fetch_add(monotonic_us() - t_load_start, std::memory_order_relaxed);
            }
        }

        g_registered_images.push_back(std::move(reg));
        g_has_registered_images.store(true, std::memory_order_release);
        if (mapped && !keep_file_mapping) {
            munmap(mapped, mapped_size);
        }
        mapped = nullptr;
    }

    if (mapped) munmap(mapped, mapped_size);
    return loaded_count;
}

extern "C" void a64jit_image_cache_save_all(void) {
    if (!jit_cache_enabled()) return;
    if (g_wow32_base.load(std::memory_order_acquire) != 0ULL) return;
    const uint64_t kusd_va = reinterpret_cast<uint64_t>(g_kusd_rw.load(std::memory_order_acquire));
    if (kusd_va == 0ULL || g_ts_tsd_offset == 0u) return;
    if (!g_has_any_blocks.load(std::memory_order_acquire)) return;

    const uint64_t t_save_start = monotonic_us();
    std::lock_guard<std::mutex> lock(g_cc_mutex);
    if (g_registered_images.empty()) return;

    /* Collect active registered images sorted by base_va for O(log N) bucketing */
    std::vector<size_t> active_idxs;
    active_idxs.reserve(g_registered_images.size());
    for (size_t i = 0; i < g_registered_images.size(); ++i) {
        if (!g_registered_images[i].unmapped) active_idxs.push_back(i);
    }
    if (active_idxs.empty()) return;
    std::sort(active_idxs.begin(), active_idxs.end(), [](size_t a, size_t b) {
        return g_registered_images[a].base_va < g_registered_images[b].base_va;
    });

    std::vector<std::vector<CodeBlockNode*>> buckets(active_idxs.size());
    uint64_t last_checked_page = UINT64_MAX;
    bool     last_page_ro_exec = false;

    auto page_is_ro_exec = [&](uint64_t page_va) -> bool {
        if (page_va == last_checked_page) return last_page_ro_exec;
        uint32_t prot = 0;
        const bool ok = (a64jit_vm_query(page_va, &prot) == 0) &&
                        ((prot & A64JIT_PROT_EXEC) != 0u) &&
                        ((prot & A64JIT_PROT_WRITE) == 0u) &&
                        ((prot & A64JIT_PROT_GUARD) == 0u);
        last_checked_page = page_va;
        last_page_ro_exec = ok;
        return ok;
    };

    for (const CodeBucket* bucket : g_all_buckets) {
        if (!bucket) continue;
        const uint32_t n = bucket->block_count.load(std::memory_order_acquire);
        for (uint32_t bi = 0; bi < n; ++bi) {
            BlockEntry* blk = bucket->blocks[bi];
            if (!blk || !blk->valid || !blk->host_code || blk->host_size < A64JIT_BLOCK_DIRECT_OFFSET) continue;
            auto* node = reinterpret_cast<CodeBlockNode*>(blk);
            const uint64_t gpc = blk->guest_pc;

            /* Binary search active_idxs for owning image */
            size_t lo = 0, hi = active_idxs.size();
            while (lo < hi) {
                size_t mid = lo + ((hi - lo) >> 1);
                if (g_registered_images[active_idxs[mid]].base_va <= gpc) lo = mid + 1;
                else hi = mid;
            }
            if (lo == 0) continue;
            const size_t b_idx = lo - 1;
            const RegisteredImage& img = g_registered_images[active_idxs[b_idx]];
            if (gpc < img.base_va || gpc >= img.end_va) continue;
            if (node->min_guest_pc < img.base_va || node->max_guest_pc_end > img.end_va) continue;

            /* Verify every 4 KiB page spanned by this superblock was NEVER modified/hooked
             * in this process and is currently strictly RO-exec. */
            bool all_ro_exec = true;
            const uint64_t p_start = node->min_guest_pc & kGuestPageMask;
            const uint64_t p_end   = (node->max_guest_pc_end - 1ULL) & kGuestPageMask;
            for (uint64_t p = p_start; ; p += kGuestPageSize) {
                if (image_page_is_dirty(img, p) || !page_is_ro_exec(p)) { all_ro_exec = false; break; }
                if (p == p_end) break;
            }
            if (!all_ro_exec) continue;

            buckets[b_idx].push_back(node);
        }
    }

    /* Persist any image that grew materially beyond what it loaded (monotonic union) */
    std::vector<SavedBlock>  sblks;
    std::vector<SavedSub>    ssubs;
    std::vector<PcMapEntry>  spcmaps;
    std::vector<SavedChain>  schs;
    std::vector<uint8_t>     file_buf;
    std::unordered_map<uint64_t, uint32_t> target_direct_off;

    for (size_t b_idx = 0; b_idx < active_idxs.size(); ++b_idx) {
        RegisteredImage& img = g_registered_images[active_idxs[b_idx]];
        const auto& nodes = buckets[b_idx];
        const size_t min_grow = std::max<size_t>(kJitCacheMinGrowDelta, static_cast<size_t>(img.loaded_blocks) / 20u);
        if (nodes.size() < kJitCacheMinSaveBlocks) continue;
        if (nodes.size() <= static_cast<size_t>(img.loaded_blocks) + min_grow) continue;

        /* Skip if a parallel sibling process already persisted >= our block count */
        {
            int efd = ::open(img.cache_path.c_str(), O_RDONLY | O_CLOEXEC);
            if (efd >= 0) {
                JitCacheHeader ehdr{};
                const bool has_hdr = (::pread(efd, &ehdr, sizeof(ehdr), 0) == static_cast<ssize_t>(sizeof(ehdr)));
                ::close(efd);
                if (has_hdr &&
                    jit_cache_header_matches(ehdr, img.base_va, img.end_va - img.base_va, img.origin, kusd_va) &&
                    ehdr.num_blocks >= nodes.size()) {
                    continue;
                }
            }
        }

        /* Materialize lazy prepatched chains onto out_chains BEFORE re-packing this image */
        if (img.lazy_incoming_pending) {
            materialize_image_incoming_locked(img);
        }

        sblks.clear();
        ssubs.clear();
        spcmaps.clear();
        schs.clear();
        target_direct_off.clear();
        target_direct_off.reserve(nodes.size() * 2);

        uint32_t cur_code_off = 0;
        std::vector<CodeBlockNode*> kept;
        kept.reserve(nodes.size());

        /* Pass 1: assign packed 16-byte-aligned offsets & collect metadata */
        for (CodeBlockNode* node : nodes) {
            if (sblks.size() >= kJitCacheMaxBlocks) break;
            const uint32_t aligned = (node->blk.host_size + 15u) & ~15u;
            if (static_cast<uint64_t>(cur_code_off) + aligned > kJitCacheMaxCodeBytes) break;
            if (spcmaps.size() + node->blk.pc_map_count > kJitCacheMaxPcMaps) break;

            SavedBlock sb{};
            sb.guest_pc         = node->blk.guest_pc;
            sb.min_guest_pc     = node->min_guest_pc;
            sb.max_guest_pc_end = node->max_guest_pc_end;
            sb.guest_size       = node->blk.guest_size;
            sb.host_off         = cur_code_off;
            sb.host_size        = node->blk.host_size;
            sb.pcmap_first      = static_cast<uint32_t>(spcmaps.size());
            sb.pcmap_count      = node->blk.pc_map_count;
            sb.sub_first        = static_cast<uint32_t>(ssubs.size());
            sb.sub_count        = 0;

            if (node->blk.pc_map && node->blk.pc_map_count > 0) {
                spcmaps.insert(spcmaps.end(), node->blk.pc_map, node->blk.pc_map + node->blk.pc_map_count);
            }

            target_direct_off[sb.guest_pc] = cur_code_off + A64JIT_BLOCK_DIRECT_OFFSET;

            for (SubBlockNode* s = node->sub_head; s != nullptr; s = s->next) {
                if (!s->blk.valid || !s->blk.host_code) continue;
                if (ssubs.size() >= kJitCacheMaxSubs) break;
                if (s->blk.host_code < node->blk.host_code) continue;
                const uint64_t delta = static_cast<uint64_t>(s->blk.host_code - node->blk.host_code);
                if (delta + A64JIT_BLOCK_DIRECT_OFFSET > node->blk.host_size) continue;
                if (s->blk.guest_pc < img.base_va || s->blk.guest_pc >= img.end_va) continue;
                SavedSub ss{};
                ss.guest_pc  = s->blk.guest_pc;
                ss.host_off  = cur_code_off + static_cast<uint32_t>(delta);
                ss.host_size = static_cast<uint32_t>(node->blk.host_size - delta);
                ssubs.push_back(ss);
                ++sb.sub_count;
                target_direct_off[ss.guest_pc] = ss.host_off + A64JIT_BLOCK_DIRECT_OFFSET;
            }

            sblks.push_back(sb);
            kept.push_back(node);
            cur_code_off += aligned;
        }
        if (sblks.size() < kJitCacheMinSaveBlocks) continue;

        /* Pass 2: collect outgoing ChainRecords and identify intra-image re-encodable chains */
        for (uint32_t i = 0; i < kept.size(); ++i) {
            CodeBlockNode* node = kept[i];
            const SavedBlock& sb = sblks[i];
            for (ChainRecord* rec = node->out_chains; rec != nullptr; rec = rec->next_outgoing) {
                if (schs.size() >= kJitCacheMaxChains) break;
                const auto* paddr = static_cast<const uint8_t*>(rec->patch_site);
                if (paddr < node->blk.host_code) continue;
                const uint64_t delta = static_cast<uint64_t>(paddr - node->blk.host_code);
                if ((delta & 3ULL) != 0ULL || delta + 4ULL > node->blk.host_size) continue;

                SavedChain sc{};
                sc.target_guest_pc = rec->target_guest_pc;
                sc.patch_off       = sb.host_off + static_cast<uint32_t>(delta);
                sc.original_insn   = rec->original_insn;
                sc.source_blk_idx  = i;
                sc.prepatched      = 0u;
                schs.push_back(sc);
            }
        }

        const JitCacheSectionOffsets offs = compute_jitcache_offsets(
            static_cast<uint32_t>(sblks.size()),
            static_cast<uint32_t>(ssubs.size()),
            static_cast<uint32_t>(spcmaps.size()),
            static_cast<uint32_t>(schs.size()),
            cur_code_off);

        file_buf.assign(static_cast<size_t>(offs.total_size), 0u);

        /* Copy packed code bytes, restore original_insn on all chains, and pre-patch intra-image chains! */
        uint8_t* packed_code = file_buf.data() + offs.code_off;
        for (size_t i = 0; i < kept.size(); ++i) {
            std::memcpy(packed_code + sblks[i].host_off, kept[i]->blk.host_code, sblks[i].host_size);
        }
        for (auto& sc : schs) {
            uint32_t insn = sc.original_insn;
            auto it = target_direct_off.find(sc.target_guest_pc);
            if (it != target_direct_off.end()) {
                uint32_t b_insn = 0;
                if (encode_arm64_b(packed_code + sc.patch_off, packed_code + it->second, &b_insn)) {
                    insn = b_insn;
                    sc.prepatched = 1u;
                }
            }
            std::memcpy(packed_code + sc.patch_off, &insn, sizeof(insn));
        }

        /* Partition cross-image chains (prepatched == 0) to front [0..num_cross_chains)
         * so warm loaders only read ~12 KiB instead of faulting in 6+ MiB of intra-image chains! */
        auto cross_end = std::partition(schs.begin(), schs.end(),
                                        [](const SavedChain& c) { return c.prepatched == 0u; });
        const uint32_t num_cross_chains = static_cast<uint32_t>(cross_end - schs.begin());

        JitCacheHeader hdr{};
        std::memcpy(hdr.magic, kJitCacheMagic, 8);
        hdr.version           = kJitCacheVersion;
        hdr.header_size       = sizeof(JitCacheHeader);
        std::memcpy(hdr.exe_uuid, get_host_exe_uuid(), 16);
        hdr.origin            = img.origin;
        hdr.canonical_base_va = img.base_va;
        hdr.image_span_bytes  = img.end_va - img.base_va;
        hdr.kusd_host_va      = kusd_va;
        hdr.wow32_base        = 0ULL;
        hdr.ts_tsd_offset     = g_ts_tsd_offset;
        hdr.ctr_el0_value     = g_synthetic_ctr_el0;
        hdr.ibtc_bits         = A64JIT_IBTC_BITS;
        hdr.block_direct_off  = A64JIT_BLOCK_DIRECT_OFFSET;
        hdr.num_blocks        = static_cast<uint32_t>(sblks.size());
        hdr.num_subs          = static_cast<uint32_t>(ssubs.size());
        hdr.num_pcmaps        = static_cast<uint32_t>(spcmaps.size());
        hdr.num_chains        = static_cast<uint32_t>(schs.size());
        hdr.code_bytes        = cur_code_off;
        hdr.flags             = num_cross_chains;

        std::memcpy(file_buf.data(), &hdr, sizeof(hdr));
        if (!sblks.empty())   std::memcpy(file_buf.data() + offs.blocks_off, sblks.data(),   sblks.size()   * sizeof(SavedBlock));
        if (!ssubs.empty())   std::memcpy(file_buf.data() + offs.subs_off,   ssubs.data(),   ssubs.size()   * sizeof(SavedSub));
        if (!spcmaps.empty()) std::memcpy(file_buf.data() + offs.pcmaps_off, spcmaps.data(), spcmaps.size() * sizeof(PcMapEntry));
        if (!schs.empty())    std::memcpy(file_buf.data() + offs.chains_off, schs.data(),    schs.size()    * sizeof(SavedChain));
        const uint64_t trailer = kJitCacheTrailerMagic;
        std::memcpy(file_buf.data() + offs.trailer_off, &trailer, sizeof(trailer));

        /* Atomic mkstemp + write + rename right beside the shared image */
        const size_t slash = img.cache_path.rfind('/');
        std::string tmp = (slash != std::string::npos ? img.cache_path.substr(0, slash) : ".") + "/new.jit.XXXXXX";
        int tfd = ::mkstemp(tmp.data());
        if (tfd >= 0) {
            fcntl(tfd, F_SETFD, FD_CLOEXEC);
            const bool ok = write_all_fd(tfd, file_buf.data(), file_buf.size());
            ::close(tfd);
            if (ok && ::rename(tmp.c_str(), img.cache_path.c_str()) == 0) {
                g_a64jit_stats.cache_blocks_saved.fetch_add(sblks.size(), std::memory_order_relaxed);
            } else {
                ::unlink(tmp.c_str());
            }
        }
    }
    g_a64jit_stats.cache_save_us.fetch_add(monotonic_us() - t_save_start, std::memory_order_relaxed);
}
