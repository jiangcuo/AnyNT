#pragma once
// The registry: Windows hive files (regf) read in place, with every change kept in
// memory and appended to a journal next to the hives, replayed at start.
//
//   \REGISTRY\MACHINE\SYSTEM     config\SYSTEM     (CurrentControlSet is a volatile link)
//   \REGISTRY\MACHINE\SOFTWARE   config\SOFTWARE
//   \REGISTRY\MACHINE\HARDWARE   built at start, volatile
//   \REGISTRY\USER\.DEFAULT      config\DEFAULT
//   \REGISTRY\USER\<user SID>    Users\user\NTUSER.DAT
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "nt.hpp"

namespace pn {

class Hive;
struct AppHive;

struct RegValue {
    std::u16string name;
    u32 type = 0;
    std::vector<u8> data;
};

struct RegNode {
    std::u16string name;
    RegNode* parent = nullptr;
    // Backing hive cell, if any; children and values are read from it on first use.
    Hive* hive = nullptr;
    u32 nk = 0;
    bool meta_loaded = false;  // metadata, values, symlink target loaded from hive
    bool loaded = false;       // all hive subkeys materialized in kids
    std::vector<std::shared_ptr<RegNode>> kids;  // sorted by upcased name
    std::unique_ptr<std::vector<std::u16string>> deleted_hive_kids;  // upcased names suppressed before kids load
    std::vector<RegValue> values;
    std::u16string cls;
    u64 last_write = 0;
    bool is_volatile = false;
    bool deleted = false;
    std::vector<std::pair<u64, u64>> later;  // from, to: records of the journal that reg_load applies
    std::u16string link;  // symbolic link target (a full registry path), if this key is a link
    std::shared_ptr<AppHive> app_hive;  // set on the root node of a dynamically loaded app/external hive
};

namespace reg {
constexpr u32 REG_NONE = 0, REG_SZ = 1, REG_EXPAND_SZ = 2, REG_BINARY = 3, REG_DWORD = 4, REG_LINK = 6,
              REG_MULTI_SZ = 7, REG_QWORD = 11;
constexpr u32 OPTION_VOLATILE = 1, OPTION_CREATE_LINK = 2, OPTION_OPEN_LINK = 8;
constexpr NTSTATUS KEY_DELETED = 0xC000017C;
}  // namespace reg

// All registry state is guarded by this lock.
std::recursive_mutex& registry_mutex();
// Holds the mutex, with what other processes have changed applied.
class RegistryLock {
public:
    RegistryLock();
private:
    std::unique_lock<std::recursive_mutex> lk_;
};

void registry_init(const std::string& root, const std::u16string& user_sid);
// Pre-warms the in-memory registry (hives + static defaults + journal replay + timezone) once
// in the zygote so forked children inherit it via COW without re-parsing hives or journal.
void registry_prewarm(const std::string& root, const std::u16string& user_sid);
// Absorbs large batches of new journal records into the zygote's COW tree between forks.
void registry_prewarm_sync();
bool registry_is_prewarmed();
// The build number of the installed Windows, 0 if its registry has none.
u32 installed_build();

// Loads a node's metadata and values from its hive without materializing all subkeys.
void reg_load_meta(RegNode& n);
// Loads a node's children and values from its hive, once.
void reg_load(RegNode& n);
// Reads subkey count / max name & class lengths directly from hive nk cell.
bool reg_hive_subkey_stats(const RegNode& n, u32& subkeys, u32& max_name, u32& max_class);
std::u16string reg_path(const RegNode& n);  // \REGISTRY\...
// Whether lsass.exe has made its policy and accounts, which it does the first time it runs. Locked.
bool security_database_exists();
RegNode* reg_child(RegNode& n, const std::u16string& name);

// Resolves a full path. Links are followed except for the final component when open_link.
NTSTATUS reg_open(const std::u16string& path, bool open_link, std::shared_ptr<RegNode>& out);
// Creates the final component if missing. created tells which happened.
NTSTATUS reg_create(const std::u16string& path, u32 options, const std::u16string& cls,
                    std::shared_ptr<RegNode>& out, bool& created);
NTSTATUS reg_delete(RegNode& n);
// Whether a key is the root of the person's own registry, which is there from the start.
bool reg_is_users(const RegNode& n);
NTSTATUS reg_load_hive(const std::u16string& target_path, const std::u16string& source_file, u32 flags,
                       std::shared_ptr<RegNode>& out);
NTSTATUS reg_unload_hive(const std::u16string& target_path);
void reg_flush(const RegNode& n);
NTSTATUS reg_rename(RegNode& n, const std::u16string& name);

const RegValue* reg_value(RegNode& n, const std::u16string& name);
NTSTATUS reg_set_value(RegNode& n, const std::u16string& name, u32 type, const u8* data, size_t size);
NTSTATUS reg_delete_value(RegNode& n, const std::u16string& name);

// Key objects (nt/registry.cpp) by path, to pass one to another process.
struct Object;
std::u16string key_path(Object* key);
std::shared_ptr<Object> open_key_path(const std::u16string& path);

}  // namespace pn
