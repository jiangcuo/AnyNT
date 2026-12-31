// The activation context every process starts with.
//
// Windows builds it in csrss from the program's manifest and the assemblies in WinSxS. The one
// assembly programs ask for in practice is version 6 of the common controls, and the comctl32.dll
// in our System32 is that version, so one fixed context serves every program: it maps the class
// names of the controls to versioned names owned by comctl32.dll. user32 does the rest: when a
// versioned class is not registered yet it loads the DLL and has it register the class.
//
// The others are private, a directory next to the program with a manifest that lists its DLLs, or shared: installers
// put these into WinSxS (driver/sxs). The context then says where the DLLs are.
//
// The layouts are the documented ACTIVATION_CONTEXT_* structures; offsets are from the start of the
// data, or of the section inside a section.
#include <dirent.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>

#include "boot.hpp"
#include "fs.hpp"
#include "image.hpp"
#include "log.hpp"
#include "vm.hpp"

namespace pn {

namespace {

using Guid = std::array<u32, 4>;

constexpr const char16_t* kClasses[] = {
    u"Button", u"ComboBox", u"ComboBoxEx32", u"ComboLBox", u"Edit", u"ListBox", u"NativeFontCtl",
    u"ReBarWindow32", u"ScrollBar", u"Static", u"SysAnimate32", u"SysDateTimePick32", u"SysHeader32",
    u"SysIPAddress32", u"SysLink", u"SysListView32", u"SysMonthCal32", u"SysPager", u"SysTabControl32",
    u"SysTreeView32", u"ToolbarWindow32", u"msctls_hotkey32", u"msctls_progress32", u"msctls_statusbar32",
    u"msctls_trackbar32", u"msctls_updown32", u"tooltips_class32",
};
#if defined(POCKETNT_X64_GUEST)
constexpr char16_t kVersion[] = u"6.0.28000.1643!";
constexpr char16_t kDll[] = u"comctl32.dll";
constexpr char16_t kIdentity[] =
    u"Microsoft.Windows.Common-Controls,language=\"*\",processorArchitecture=\"amd64\","
    u"publicKeyToken=\"6595b64144ccf1df\",type=\"win32\",version=\"6.0.28000.1643\"";
constexpr char16_t kIdentityWow[] =
    u"Microsoft.Windows.Common-Controls,language=\"*\",processorArchitecture=\"x86\","
    u"publicKeyToken=\"6595b64144ccf1df\",type=\"win32\",version=\"6.0.28000.1643\"";
#else
constexpr char16_t kVersion[] = u"6.0.26100.4202!";
constexpr char16_t kDll[] = u"comctl32.dll";
constexpr char16_t kIdentity[] =
    u"Microsoft.Windows.Common-Controls,language=\"*\",processorArchitecture=\"arm64\","
    u"publicKeyToken=\"6595b64144ccf1df\",type=\"win32\",version=\"6.0.26100.4202\"";
#endif

struct Blob {
    std::vector<u8> b;
    u32 reserve(u32 n) {
        b.resize((b.size() + 7) & ~size_t(7));
        u32 at = static_cast<u32>(b.size());
        b.resize(at + n);
        return at;
    }
    void put(u32 at, std::initializer_list<u32> v) { std::memcpy(&b[at], v.begin(), v.size() * 4); }
    u32 str(const std::u16string& s) {
        u32 at = reserve(static_cast<u32>(s.size() * 2 + 2));
        std::memcpy(&b[at], s.data(), s.size() * 2);
        return at;
    }
};

u32 hash_x65599(const std::u16string& s) {
    u32 h = 0;
    for (char16_t ch : s) h = h * 65599 + (ch >= u'a' && ch <= u'z' ? ch - 32 : ch);
    return h;
}

bool parse_guid(const std::string& s, Guid& out) {
    unsigned a, b, c, d[8];
    if (std::sscanf(s.c_str(), "{%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x}",
                    &a, &b, &c, d, d + 1, d + 2, d + 3, d + 4, d + 5, d + 6, d + 7) != 11 ||
        b >= 0x10000 || c >= 0x10000)
        return false;
    out = {
        a,
        b | (c << 16),
        d[0] | (d[1] << 8) | (d[2] << 16) | (d[3] << 24),
        d[4] | (d[5] << 8) | (d[6] << 16) | (d[7] << 24),
    };
    return true;
}

std::string read_text_file(const std::string& path) {
    FILE* f = std::fopen(path.c_str(), "re");
    if (!f) return {};
    std::string out;
    if (std::fseek(f, 0, SEEK_END) == 0) {
        long sz = std::ftell(f);
        if (sz > 0 && sz <= (16 << 20)) {
            std::fseek(f, 0, SEEK_SET);
            out.resize(static_cast<size_t>(sz));
            out.resize(std::fread(out.data(), 1, out.size(), f));
        }
    }
    std::fclose(f);
    return out;
}

std::string strip_xml_comments(const std::string& xml) {
    if (xml.find("<!--") == std::string::npos) return xml;
    std::string out;
    out.reserve(xml.size());
    size_t pos = 0;
    while (pos < xml.size()) {
        size_t c = xml.find("<!--", pos);
        if (c == std::string::npos) {
            out.append(xml, pos, std::string::npos);
            break;
        }
        out.append(xml, pos, c - pos);
        size_t end = xml.find("-->", c + 4);
        if (end == std::string::npos) break;
        pos = end + 3;
    }
    return out;
}

// Extract the value of `attribute` from a tag's attribute substring (the text between tag name and `>`).
bool tag_attr(const std::string& tag, const std::string& attribute, std::string& value) {
    for (size_t p = 0; (p = tag.find(attribute, p)) != std::string::npos; p += attribute.size()) {
        if (p == 0 || !std::isspace(static_cast<u8>(tag[p - 1]))) continue;
        size_t q = tag.find_first_not_of(" \t\r\n", p + attribute.size());
        if (q == std::string::npos || tag[q] != '=') continue;
        q = tag.find_first_not_of(" \t\r\n", q + 1);
        if (q == std::string::npos || (tag[q] != '"' && tag[q] != '\'')) continue;
        size_t close = tag.find(tag[q], q + 1);
        if (close == std::string::npos) return false;
        value = tag.substr(q + 1, close - q - 1);
        return true;
    }
    return false;
}

// Iterate every opening/self-closing element `<name ...>` (optionally namespace-prefixed `<ns:name ...>`).
template <class Fn>
void for_each_tag(const std::string& xml, const std::string& name, Fn&& fn) {
    for (size_t at = 0; (at = xml.find(name, at)) != std::string::npos;) {
        const char before = at ? xml[at - 1] : 0;
        const size_t after_pos = at + name.size();
        const char after = after_pos < xml.size() ? xml[after_pos] : 0;
        size_t end = xml.find('>', after_pos);
        if (end == std::string::npos) break;
        at = end + 1;
        if (before != '<' && before != ':') continue;
        if (after != '>' && after != '/' && !std::isspace(static_cast<u8>(after))) continue;
        bool self_closing = false;
        size_t trim = end;
        while (trim > after_pos && std::isspace(static_cast<u8>(xml[trim - 1]))) --trim;
        if (trim > after_pos && xml[trim - 1] == '/') {
            self_closing = true;
            --trim;
        }
        fn(xml.substr(after_pos, trim - after_pos), end + 1, self_closing);
    }
}

// The program's manifest: its resource of the type 24 and the name 1.
std::string manifest_of(u64 base) {
    const u8* image = gp<u8>(base);
    auto rd = [](const u8* p) {
        u32 v;
        std::memcpy(&v, p, 4);
        return v;
    };
    const u8* nt = image + rd(image + 0x3C);
    const bool wide = nt[0x19] == 2;  // PE32+, whose directories come later
    u32 rva = rd(nt + 0x18 + (wide ? 0x70 : 0x60) + 2 * 8);
    if (nt[0x18] != 0x0B || !rva) return {};
    const u8* root = image + rva;
    // A directory: 16 bytes, of which two counts at 12, then {id, offset}.
    auto find = [&](const u8* dir, u32 id) -> u32 {
        u32 counts = rd(dir + 12), n = (counts & 0xFFFF) + (counts >> 16);
        for (u32 i = 0; i < n; ++i)
            if (id == ~0u || rd(dir + 16 + i * 8) == id) return rd(dir + 20 + i * 8);
        return 0;
    };
    u32 at = find(root, 24);
    if (at & 0x80000000) at = find(root + (at & 0x7FFFFFFF), 1);
    if (at & 0x80000000) at = find(root + (at & 0x7FFFFFFF), ~0u);
    if (!at || at & 0x80000000) return {};
    return std::string(reinterpret_cast<const char*>(image + rd(root + at)), rd(root + at + 4));
}

// The values of `attribute` in every element <name ...> of a manifest. The element may have a namespace's prefix, as
// in manifests that mt.exe merged: <ms_compatibility:supportedOS ...> is the same to Windows.
std::vector<std::string> attributes(const std::string& xml, const std::string& name, const std::string& attribute) {
    std::vector<std::string> out;
    for_each_tag(xml, name, [&](const std::string& tag, size_t, bool) {
        std::string v;
        if (tag_attr(tag, attribute, v)) out.push_back(std::move(v));
    });
    return out;
}

struct Private {
    std::u16string dll, directory;  // the latter ends with a backslash
};

struct ComServer {
    Guid clsid{};
    Guid tlbid{};
    u32 threading_model = 3;  // 1=Apartment, 2=Free, 3=Single, 4=Both, 5=Neutral
    std::u16string module;
    std::u16string progid;
};

struct ComInterface {
    Guid iid{};
    Guid ps_clsid{};
    Guid tlbid{};
    Guid base_iid{};
    u32 flags = 0;  // 1=NumMethodsValid, 2=BaseInterfaceValid
    u32 num_methods = 0;
    std::u16string name;
};

struct ComTypelib {
    Guid tlbid{};
    std::u16string module;
    std::u16string helpdir;
    u16 resource_id = 0;
    u16 lib_flags = 0;
    u16 major = 0;
    u16 minor = 0;
};

struct ComProgId {
    std::u16string progid;
    Guid clsid{};
};

struct ManifestData {
    std::vector<Private> dlls;
    std::vector<ComServer> com_servers;
    std::vector<ComInterface> com_interfaces;
    std::vector<ComTypelib> com_typelibs;
    std::vector<ComProgId> com_progids;
    std::set<u32> seen_dll_hashes;
    std::set<Guid> seen_clsids;
    std::set<Guid> seen_iids;
    std::set<Guid> seen_tlbids;
    std::set<u32> seen_progid_hashes;
};

u32 parse_threading_model(const std::string& s) {
    if (s == "Apartment" || s == "apartment") return 1;
    if (s == "Free" || s == "free") return 2;
    if (s == "Both" || s == "both") return 4;
    if (s == "Neutral" || s == "neutral") return 5;
    return 3;  // Single / default
}

std::u16string expand_manifest_env(std::u16string s) {
    for (char16_t& c : s)
        if (c == u'/') c = u'\\';
    const std::pair<const char16_t*, const char16_t*> vars[] = {
        {u"%SYSTEMROOT%", u"C:\\Windows"},
        {u"%WINDIR%", u"C:\\Windows"},
        {u"%PROGRAMFILES%", g_wow ? u"C:\\Program Files (x86)" : u"C:\\Program Files"},
        {u"%PROGRAMFILES(X86)%", u"C:\\Program Files (x86)"},
        {u"%PROGRAMW6432%", u"C:\\Program Files"},
    };
    for (const auto& [var, val] : vars) {
        const std::u16string v(var);
        for (;;) {
            const std::u16string up = upcase(s);
            const size_t at = up.find(v);
            if (at == std::u16string::npos) break;
            s.replace(at, v.size(), val);
        }
    }
    return s;
}

void parse_manifest_tree(const std::string& raw_xml, const std::u16string& cur_dir, const std::u16string& exe_dir,
                         std::set<std::string>& visited, ManifestData& out) {
    const std::string xml = strip_xml_comments(raw_xml);
    const std::u16string dos_dir = cur_dir.compare(0, 4, u"\\??\\") == 0 ? cur_dir.substr(4) : cur_dir;

    auto add_iface = [&](const std::string& tag, bool allow_self_ps) {
        std::string s_iid, s_ps, s_num, s_tlb, s_base, s_name;
        if (!tag_attr(tag, "iid", s_iid)) return;
        ComInterface ci;
        if (!parse_guid(s_iid, ci.iid)) return;
        if (tag_attr(tag, "proxyStubClsid32", s_ps)) {
            if (!parse_guid(s_ps, ci.ps_clsid)) return;
        } else if (allow_self_ps) {
            ci.ps_clsid = ci.iid;
        } else {
            return;
        }
        if (!out.seen_iids.insert(ci.iid).second) return;
        if (tag_attr(tag, "numMethods", s_num) && !s_num.empty()) {
            ci.num_methods = static_cast<u32>(std::strtoul(s_num.c_str(), nullptr, 10));
            ci.flags |= 1;
        }
        if (tag_attr(tag, "tlbid", s_tlb)) parse_guid(s_tlb, ci.tlbid);
        if (tag_attr(tag, "baseInterface", s_base) && parse_guid(s_base, ci.base_iid)) ci.flags |= 2;
        if (tag_attr(tag, "name", s_name)) ci.name = widen(s_name);
        out.com_interfaces.push_back(std::move(ci));
    };

    // 1. Parse <file name="..."> and nested <comClass>, <typelib>, <comInterfaceProxyStub>.
    for_each_tag(xml, "file", [&](const std::string& tag, size_t body_start, bool self_closing) {
        std::string file_name;
        if (!tag_attr(tag, "name", file_name) || file_name.empty()) return;
        std::u16string wfile = widen(file_name);
        std::u16string file_dir = dos_dir;
        std::u16string base_name = wfile;
        size_t slash = wfile.rfind(u'\\');
        if (slash != std::u16string::npos) {
            file_dir += wfile.substr(0, slash + 1);
            base_name = wfile.substr(slash + 1);
        }
        bool add_redirect = true;
        std::string load_from;
        if (tag_attr(tag, "loadFrom", load_from) && !load_from.empty()) {
            std::u16string lf = expand_manifest_env(widen(load_from));
            if (lf.find(u'%') != std::u16string::npos) {
                add_redirect = false;  // unexpanded env var: let Windows use default DLL search order
            } else {
                const size_t lslash = lf.rfind(u'\\');
                if (lslash != std::u16string::npos) {
                    std::u16string dir = lf.substr(0, lslash + 1);
                    if (dir.size() >= 2 && dir[1] == u':') file_dir = std::move(dir);
                    else file_dir = dos_dir + dir;
                }
            }
        }
        if (add_redirect && !base_name.empty() && out.seen_dll_hashes.insert(hash_x65599(base_name)).second)
            out.dlls.push_back({base_name, file_dir});

        if (self_closing) return;
        size_t body_end = xml.find("</file>", body_start);
        if (body_end == std::string::npos) {
            size_t close = xml.find(":file>", body_start);
            if (close != std::string::npos && close >= 2) {
                size_t lt = xml.rfind("</", close);
                if (lt != std::string::npos && lt >= body_start) body_end = lt;
            }
        }
        if (body_end == std::string::npos) return;
        const std::string body = xml.substr(body_start, body_end - body_start);

        for_each_tag(body, "comClass", [&](const std::string& ctag, size_t, bool) {
            std::string s_clsid, s_tm, s_tlb, s_progid;
            if (!tag_attr(ctag, "clsid", s_clsid)) return;
            ComServer cs;
            if (!parse_guid(s_clsid, cs.clsid)) return;
            if (!out.seen_clsids.insert(cs.clsid).second) return;
            if (tag_attr(ctag, "threadingModel", s_tm)) cs.threading_model = parse_threading_model(s_tm);
            if (tag_attr(ctag, "tlbid", s_tlb)) parse_guid(s_tlb, cs.tlbid);
            if (tag_attr(ctag, "progid", s_progid) && !s_progid.empty()) {
                cs.progid = widen(s_progid);
                if (out.seen_progid_hashes.insert(hash_x65599(cs.progid)).second)
                    out.com_progids.push_back({cs.progid, cs.clsid});
            }
            cs.module = base_name;
            out.com_servers.push_back(std::move(cs));
        });

        for_each_tag(body, "typelib", [&](const std::string& ttag, size_t, bool) {
            std::string s_tlb, s_ver, s_help, s_res;
            if (!tag_attr(ttag, "tlbid", s_tlb)) return;
            ComTypelib tl;
            if (!parse_guid(s_tlb, tl.tlbid)) return;
            if (!out.seen_tlbids.insert(tl.tlbid).second) return;
            if (tag_attr(ttag, "version", s_ver)) {
                unsigned maj = 0, min = 0;
                if (std::sscanf(s_ver.c_str(), "%x.%x", &maj, &min) >= 1) {
                    tl.major = static_cast<u16>(maj);
                    tl.minor = static_cast<u16>(min);
                }
            }
            if (tag_attr(ttag, "helpdir", s_help) && !s_help.empty()) tl.helpdir = widen(s_help);
            if (tag_attr(ttag, "resourceid", s_res) && !s_res.empty())
                tl.resource_id = static_cast<u16>(std::strtoul(s_res.c_str(), nullptr, 0));
            tl.module = base_name;
            out.com_typelibs.push_back(std::move(tl));
        });

        for_each_tag(body, "comInterfaceProxyStub", [&](const std::string& itag, size_t, bool) {
            add_iface(itag, true);
        });
    });

    // 2. Parse assembly-level <comInterfaceExternalProxyStub .../>.
    for_each_tag(xml, "comInterfaceExternalProxyStub", [&](const std::string& itag, size_t, bool) {
        add_iface(itag, false);
    });

    // 3. Recursively follow private <dependentAssembly><assemblyIdentity name="..."/> dependencies.
    size_t dep_pos = 0;
    while ((dep_pos = xml.find("<dependentAssembly", dep_pos)) != std::string::npos) {
        size_t dep_end = xml.find("</dependentAssembly>", dep_pos);
        if (dep_end == std::string::npos) break;
        const std::string dep_block = xml.substr(dep_pos, dep_end - dep_pos);
        dep_pos = dep_end + 20;
        for (const std::string& name : attributes(dep_block, "assemblyIdentity", "name")) {
            if (name.empty() || name.starts_with("Microsoft.Windows.")) continue;
            std::u16string wname = widen(name);
            const std::array<std::u16string, 4> candidates = {
                cur_dir + wname + u".manifest",
                cur_dir + wname + u"\\" + wname + u".manifest",
                exe_dir + wname + u".manifest",
                exe_dir + wname + u"\\" + wname + u".manifest",
            };
            for (const std::u16string& cand : candidates) {
                ResolvedPath rp;
                if (!nt_success(resolve_nt_path(cand, rp)) || !rp.exists) continue;
                if (!visited.insert(rp.host).second) break;
                std::string text = read_text_file(rp.host);
                if (text.empty()) continue;
                std::u16string next_dir = cand.substr(0, cand.rfind(u'\\') + 1);
                PN_TRACE("[sxs] assembly %s in %s (%zu bytes)", name.c_str(), narrow(next_dir).c_str(), text.size());
                parse_manifest_tree(text, next_dir, exe_dir, visited, out);
                break;
            }
        }
    }
}

// Parse the program's manifest and all private dependent manifests transitively.
ManifestData collect_private_manifests(const std::u16string& program, u64 base) {
    ManifestData out;
    std::u16string exe_dir = program.substr(0, program.rfind(u'\\') + 1);
    std::string xml = manifest_of(base);
    if (xml.empty()) {
        ResolvedPath rp;
        if (nt_success(resolve_nt_path(program + u".manifest", rp)) && rp.exists) xml = read_text_file(rp.host);
    }
    if (xml.empty()) return out;
    std::set<std::string> visited;
    parse_manifest_tree(xml, exe_dir, exe_dir, visited, out);
    if (!out.com_servers.empty() || !out.com_interfaces.empty() || !out.com_typelibs.empty()) {
        PN_INFO("[sxs] %s: %zu private DLLs, %zu COM servers, %zu COM interfaces, %zu typelibs, %zu progids",
                narrow(program).c_str(), out.dlls.size(), out.com_servers.size(), out.com_interfaces.size(),
                out.com_typelibs.size(), out.com_progids.size());
    }
    return out;
}

// The DLLs of the shared assemblies, for the program's processor. It gets all of them, asked for or not: DLLs
// it loads later have manifests of their own, and share this context. Of several versions the newest serves, which is
// what the policies installed with them say.
void add_shared_dlls(std::vector<Private>& out, u64 base) {
    ResolvedPath rp;
    const std::u16string store = u"C:\\Windows\\WinSxS\\";
    if (!nt_success(resolve_nt_path(u"\\??\\" + store + u"Manifests", rp)) || !rp.exists) return;
    DIR* dir = opendir(rp.host.c_str());
    if (!dir) return;
    u32 nt;
    std::memcpy(&nt, gp<u8>(base) + 0x3C, 4);
    const u16 machine = *gp<u16>(base + nt + 4);
    const std::string processor = machine == 0x14C ? "x86_" : machine == 0x8664 ? "amd64_" : "arm64_";
    struct Shared {
        std::array<u32, 4> version;
        std::u16string directory;
    };
    std::map<std::u16string, Shared> newest;  // by DLL
    while (dirent* e = readdir(dir)) {
        std::string name = e->d_name;
        if (!name.starts_with(processor) || !name.ends_with(".manifest") || name.starts_with(processor + "microsoft.windows.")) continue;
        std::string text = read_text_file(rp.host + "/" + name);
        if (text.empty()) continue;
        name.resize(name.size() - 9);
        // processor_name_token_version_language
        const size_t language = name.rfind('_'), version = language ? name.rfind('_', language - 1) : std::string::npos;
        std::array<u32, 4> v{};
        if (version == std::string::npos || std::sscanf(name.c_str() + version + 1, "%u.%u.%u.%u", &v[0], &v[1], &v[2], &v[3]) != 4) continue;
        for (const std::string& dll : attributes(text, "file", "name")) {
            std::u16string key = widen(dll);
            for (char16_t& c : key)
                if (c >= u'A' && c <= u'Z') c += 32;
            auto [it, first] = newest.try_emplace(key);
            if (first || it->second.version < v) it->second = {v, store + widen(name) + u"\\"};
        }
    }
    closedir(dir);
    for (auto& [dll, where] : newest)
        if (std::none_of(out.begin(), out.end(), [&](const Private& p) { return hash_x65599(p.dll) == hash_x65599(dll); })) out.push_back({dll, where.directory});
    PN_TRACE("    %zu DLLs in shared assemblies", newest.size());
}

// What the program's manifest says of DPI, by namespace and name. For a program that says nothing see
// win32k::thread_dpi_context.
struct Setting {
    std::u16string space, name, value;
};
std::vector<Setting> settings(u64 base) {
    std::vector<Setting> out;
    const std::string xml = manifest_of(base);
    auto text = [&](const std::string& name) {
        for (size_t at = 0; (at = xml.find(name, at)) != std::string::npos; at += name.size()) {
            const char before = at ? xml[at - 1] : 0, after = at + name.size() < xml.size() ? xml[at + name.size()] : 0;
            if ((before != '<' && before != ':') || (after != '>' && !std::isspace(static_cast<u8>(after)))) continue;
            size_t from = xml.find('>', at), to = xml.find('<', at);
            if (from == std::string::npos || to == std::string::npos || to < from) break;
            std::string v = xml.substr(from + 1, to - from - 1);
            v.erase(0, v.find_first_not_of(" \t\r\n"));
            v.erase(v.find_last_not_of(" \t\r\n") + 1);
            return v;
        }
        return std::string();
    };
    const std::string aware = text("dpiAware"), awareness = text("dpiAwareness");
    if (!aware.empty()) out.push_back({u"http://schemas.microsoft.com/SMI/2005/WindowsSettings", u"dpiAware", widen(aware)});
    if (!awareness.empty()) out.push_back({u"http://schemas.microsoft.com/SMI/2016/WindowsSettings", u"dpiAwareness", widen(awareness)});
    std::sort(out.begin(), out.end(), [](auto& a, auto& b) { return hash_x65599(a.name) < hash_x65599(b.name); });
    return out;
}

// The versions of Windows a program's manifest says it knows, as GUIDs, and the build it was tested up to. A program
// may ask for them (QueryActCtxW).
struct Known {
    std::vector<Guid> systems;
    u64 tested = 0;
};
Known known_systems(u64 base) {
    Known out;
    const std::string xml = manifest_of(base);
    for (const std::string& id : attributes(xml, "supportedOS", "Id")) {
        Guid g;
        if (parse_guid(id, g)) out.systems.push_back(g);
    }
    for (const std::string& v : attributes(xml, "maxversiontested", "Id")) {
        unsigned n[4] = {};
        if (std::sscanf(v.c_str(), "%u.%u.%u.%u", n, n + 1, n + 2, n + 3) >= 3)
            out.tested = std::max<u64>(out.tested, u64(n[0] & 0xFFFF) << 48 | u64(n[1] & 0xFFFF) << 32 | u64(n[2] & 0xFFFF) << 16 | (n[3] & 0xFFFF));
    }
    return out;
}

struct GuidEntry {
    Guid guid{};
    u32 data_off = 0;  // absolute offset in Blob
    u32 data_len = 0;
    u32 roster_idx = 1;
};

// Emit ACTIVATION_CONTEXT_GUID_SECTION_HEADER ('dHsG') + element list + O(1) hash table.
// Caller reserves `sec` (0x28 bytes) and payload records first, then calls finalize_guid_section.
void finalize_guid_section(Blob& o, u32 sec, const std::vector<GuidEntry>& items) {
    const u32 n = static_cast<u32>(items.size());
    const u32 list = o.reserve(n * 0x1C);
    const u32 nbuckets = n > 64 ? 257u : 31u;
    std::vector<std::vector<u32>> buckets(nbuckets);
    for (u32 i = 0; i < n; ++i) {
        const u32 ent = list + i * 0x1C;
        const auto& g = items[i].guid;
        o.put(ent, {g[0], g[1], g[2], g[3], items[i].data_off - sec, items[i].data_len, items[i].roster_idx});
        buckets[g[0] % nbuckets].push_back(ent - sec);
    }
    const u32 hash_tbl = o.reserve(8);
    const u32 bucket_arr = o.reserve(nbuckets * 8);
    o.put(hash_tbl, {nbuckets, bucket_arr - sec});
    for (u32 b = 0; b < nbuckets; ++b) {
        const auto& chain = buckets[b];
        if (chain.empty()) continue;
        const u32 chain_off = o.reserve(static_cast<u32>(chain.size() * 4));
        std::memcpy(&o.b[chain_off], chain.data(), chain.size() * 4);
        o.put(bucket_arr + b * 8, {static_cast<u32>(chain.size()), chain_off - sec});
    }
    // Magic='dHsG', HeaderSize=0x28, FormatVersion=1, DataFormatVersion=1, Flags=0,
    // ElementCount, ElementListOffset, SearchStructureOffset, UserDataOffset=0, UserDataSize=0
    o.put(sec, {0x64487347, 0x28, 1, 1, 0, n, list - sec, hash_tbl - sec, 0, 0});
}

}  // namespace

std::vector<u8> default_activation_context(const std::u16string& program, u64 base) {
    Blob o;
    ManifestData md = collect_private_manifests(program, base);
    add_shared_dlls(md.dlls, base);
    std::sort(md.dlls.begin(), md.dlls.end(), [](auto& a, auto& b) { return hash_x65599(a.dll) < hash_x65599(b.dll); });

    u32 head = o.reserve(0x20);
    // The assembly roster: entry 0 is unused, 1 is the program, 2 the common controls.
    u32 roster = o.reserve(0x14), assemblies = o.reserve(3 * 0x18);
    std::vector<std::array<u32, 4>> toc_entries;

    // Section 1: what is known of each assembly.
    u32 info = o.reserve(0x2C), info_list = o.reserve(2 * 0x18);
    for (u32 i = 0; i < 2; ++i) {
#if defined(POCKETNT_X64_GUEST)
        std::u16string id = i ? (g_wow ? kIdentityWow : kIdentity) : u"PocketNT.Program,type=\"win32\",version=\"1.0.0.0\"";
#else
        std::u16string id = i ? kIdentity : u"PocketNT.Program,type=\"win32\",version=\"1.0.0.0\"";
#endif
        u32 name = o.str(id), bytes = static_cast<u32>(id.size() * 2);
        u32 d = o.reserve(0x78);
        o.put(d, {0x78, i ? 0u : 1u, bytes, name - info});
        o.put(info_list + i * 0x18, {hash_x65599(id), name - info, bytes, d - info, 0x78, i + 1});
        o.put(assemblies + (i + 1) * 0x18, {i ? 0u : 2u, hash_x65599(id), name, bytes, d, 0x78});
    }
    o.put(info, {0x64487353, 0x2C, 1, 1, 1, 2, info_list - info, 1, 0, 0, 0});
    toc_entries.push_back({1, info, static_cast<u32>(o.b.size()) - info, 1});

    // Section 2: where DLLs are.
    u32 count = static_cast<u32>(md.dlls.size());
    u32 redirect = o.reserve(0x2C), where = o.reserve(count * 0x18);
    for (u32 i = 0; i < count; ++i) {
        u32 key = o.str(md.dlls[i].dll), path = o.str(md.dlls[i].directory);
        u32 bytes = static_cast<u32>(md.dlls[i].directory.size() * 2);
        u32 d = o.reserve(0x14), segment = o.reserve(8);
        o.put(segment, {bytes, path - redirect});
        o.put(d, {0x14, 0 /*the whole path but the name*/, bytes, 1, segment - redirect});
        o.put(where + i * 0x18, {hash_x65599(md.dlls[i].dll), key - redirect, static_cast<u32>(md.dlls[i].dll.size() * 2), d - redirect, 0x14, 1});
    }
    o.put(redirect, {0x64487353, 0x2C, 1, 1, 3, count, where - redirect, 1, 0, 0, 0});
    toc_entries.push_back({2, redirect, static_cast<u32>(o.b.size()) - redirect, 1});

    // Section 3: window classes, sorted by hash.
    std::vector<std::u16string> names(std::begin(kClasses), std::end(kClasses));
    std::sort(names.begin(), names.end(), [](auto& a, auto& b) { return hash_x65599(a) < hash_x65599(b); });
    u32 n = static_cast<u32>(names.size());
    u32 sec = o.reserve(0x2C), list = o.reserve(n * 0x18);
    u32 dll = o.str(kDll);
    for (u32 i = 0; i < n; ++i) {
        u32 key = o.str(names[i]);
        u32 d = o.reserve(0x18);
        std::u16string v = kVersion + names[i];
        u32 vn = o.str(v);
        o.put(d, {0x18, 0, static_cast<u32>(v.size() * 2), vn - d, sizeof(kDll) - 2, dll - sec});
        o.put(list + i * 0x18, {hash_x65599(names[i]), key - sec, static_cast<u32>(names[i].size() * 2), d - sec, 0x18, 2});
    }
    // Case-insensitive, entries in hash order, x65599 hashes.
    o.put(sec, {0x64487353, 0x2C, 1, 1, 3, n, list - sec, 1, 0, 0, 0});
    toc_entries.push_back({3, sec, static_cast<u32>(o.b.size()) - sec, 1});

    // Section 4: COM server redirection (GUID section).
    if (!md.com_servers.empty()) {
        u32 sec4 = o.reserve(0x28);
        std::map<std::u16string, u32> mod_offs;
        std::vector<GuidEntry> items;
        items.reserve(md.com_servers.size());
        for (const ComServer& cs : md.com_servers) {
            auto [it, inserted] = mod_offs.try_emplace(cs.module, 0);
            if (inserted) it->second = o.str(cs.module);
            u32 d = o.reserve(0x78);
            u32 prog_off = cs.progid.empty() ? 0 : o.str(cs.progid);
            u32 prog_len = static_cast<u32>(cs.progid.size() * 2);
            u32 data_len = prog_off ? static_cast<u32>(o.b.size()) - d : 0x78u;
            o.put(d, {
                0x78, 0, cs.threading_model,
                cs.clsid[0], cs.clsid[1], cs.clsid[2], cs.clsid[3],
                cs.clsid[0], cs.clsid[1], cs.clsid[2], cs.clsid[3],
                cs.clsid[0], cs.clsid[1], cs.clsid[2], cs.clsid[3],
                cs.tlbid[0], cs.tlbid[1], cs.tlbid[2], cs.tlbid[3],
                static_cast<u32>(cs.module.size() * 2), it->second - sec4,
                prog_len, prog_off ? prog_off - d : 0u,
                0, 0, 0, 0, 0, 0, 0,
            });
            items.push_back({cs.clsid, d, data_len, 1});
        }
        finalize_guid_section(o, sec4, items);
        toc_entries.push_back({4, sec4, static_cast<u32>(o.b.size()) - sec4, 2});
    }

    // Section 5: COM interface proxy/stub redirection (GUID section).
    if (!md.com_interfaces.empty()) {
        u32 sec5 = o.reserve(0x28);
        std::vector<GuidEntry> items;
        items.reserve(md.com_interfaces.size());
        for (const ComInterface& ci : md.com_interfaces) {
            u32 d = o.reserve(0x44);
            u32 name_off = ci.name.empty() ? 0 : o.str(ci.name);
            u32 name_len = static_cast<u32>(ci.name.size() * 2);
            u32 data_len = name_off ? static_cast<u32>(o.b.size()) - d : 0x44u;
            o.put(d, {
                0x44, ci.flags,
                ci.ps_clsid[0], ci.ps_clsid[1], ci.ps_clsid[2], ci.ps_clsid[3],
                ci.num_methods,
                ci.tlbid[0], ci.tlbid[1], ci.tlbid[2], ci.tlbid[3],
                ci.base_iid[0], ci.base_iid[1], ci.base_iid[2], ci.base_iid[3],
                name_len, name_off ? name_off - d : 0u,
            });
            items.push_back({ci.iid, d, data_len, 1});
        }
        finalize_guid_section(o, sec5, items);
        toc_entries.push_back({5, sec5, static_cast<u32>(o.b.size()) - sec5, 2});
    }

    // Section 6: COM type library redirection (GUID section).
    if (!md.com_typelibs.empty()) {
        u32 sec6 = o.reserve(0x28);
        std::map<std::u16string, u32> mod_offs;
        std::vector<GuidEntry> items;
        items.reserve(md.com_typelibs.size());
        for (const ComTypelib& tl : md.com_typelibs) {
            auto [it, inserted] = mod_offs.try_emplace(tl.module, 0);
            if (inserted) it->second = o.str(tl.module);
            u32 d = o.reserve(0x20);
            u32 help_off = tl.helpdir.empty() ? 0 : o.str(tl.helpdir);
            u32 help_len = static_cast<u32>(tl.helpdir.size() * 2);
            u32 data_len = help_off ? static_cast<u32>(o.b.size()) - d : 0x20u;
            o.put(d, {
                0x20, 0,
                static_cast<u32>(tl.module.size() * 2), it->second - sec6,
                static_cast<u32>(tl.resource_id) | (static_cast<u32>(tl.lib_flags) << 16),
                help_len, help_off ? help_off - d : 0u,
                static_cast<u32>(tl.major) | (static_cast<u32>(tl.minor) << 16),
            });
            items.push_back({tl.tlbid, d, data_len, 1});
        }
        finalize_guid_section(o, sec6, items);
        toc_entries.push_back({6, sec6, static_cast<u32>(o.b.size()) - sec6, 2});
    }

    // Section 7: COM ProgID redirection (String section).
    if (!md.com_progids.empty()) {
        std::sort(md.com_progids.begin(), md.com_progids.end(),
                  [](auto& a, auto& b) { return hash_x65599(a.progid) < hash_x65599(b.progid); });
        u32 pcnt = static_cast<u32>(md.com_progids.size());
        u32 sec7 = o.reserve(0x2C), plist = o.reserve(pcnt * 0x18);
        for (u32 i = 0; i < pcnt; ++i) {
            const ComProgId& cp = md.com_progids[i];
            u32 key = o.str(cp.progid);
            u32 goff = o.reserve(0x10);
            o.put(goff, {cp.clsid[0], cp.clsid[1], cp.clsid[2], cp.clsid[3]});
            u32 d = o.reserve(0x0C);
            o.put(d, {0x0C, 0, goff - sec7});
            o.put(plist + i * 0x18, {hash_x65599(cp.progid), key - sec7, static_cast<u32>(cp.progid.size() * 2), d - sec7, 0x0C, 1});
        }
        o.put(sec7, {0x64487353, 0x2C, 1, 1, 3, pcnt, plist - sec7, 1, 0, 0, 0});
        toc_entries.push_back({7, sec7, static_cast<u32>(o.b.size()) - sec7, 1});
    }

    // Section 10: settings.
    const std::vector<Setting> said = settings(base);
    count = static_cast<u32>(said.size());
    u32 set = o.reserve(0x2C), set_list = o.reserve(count * 0x18);
    for (u32 i = 0; i < count; ++i) {
        const Setting& s = said[i];
        auto bytes = [](const std::u16string& v) { return static_cast<u32>(v.size() * 2); };
        u32 d = o.reserve(0x20), space = o.str(s.space), name = o.str(s.name), value = o.str(s.value);  // from d, forwards
        o.put(d, {0x20, 0, bytes(s.space), space - d, bytes(s.name), name - d, bytes(s.value), value - d});
        o.put(set_list + i * 0x18, {hash_x65599(s.name), name - set, bytes(s.name), d - set, 0x20, 1});
    }
    o.put(set, {0x64487353, 0x2C, 1, 1, 3, count, set_list - set, 1, 0, 0, 0});
    toc_entries.push_back({10, set, static_cast<u32>(o.b.size()) - set, 1});

    // Section 11: {count; {GUID, type, the version tested} each}.
    const Known known = known_systems(base);
    count = static_cast<u32>(known.systems.size()) + (known.tested != 0);
    u32 compat = o.reserve(8 + count * 0x20);
    o.put(compat, {count, 0});
    for (u32 i = 0; i < known.systems.size(); ++i) {
        auto& g = known.systems[i];
        o.put(compat + 8 + i * 0x20, {g[0], g[1], g[2], g[3], 1 /*a system*/, 0, 0, 0});
    }
    if (known.tested)
        o.put(compat + 8 + (count - 1) * 0x20, {0, 0, 0, 0, 3 /*tested up to*/, 0, static_cast<u32>(known.tested), static_cast<u32>(known.tested >> 32)});
    toc_entries.push_back({11, compat, static_cast<u32>(o.b.size()) - compat, 0});

    // TOC header + sorted TOC entries (strictly ascending section IDs: 1,2,3,[4],[5],[6],[7],10,11).
    u32 toc = o.reserve(0x10);
    u32 entries = o.reserve(static_cast<u32>(toc_entries.size() * 0x10));
    for (size_t i = 0; i < toc_entries.size(); ++i)
        o.put(entries + static_cast<u32>(i * 0x10), {toc_entries[i][0], toc_entries[i][1], toc_entries[i][2], toc_entries[i][3]});

    u32 total = static_cast<u32>(o.b.size());
    o.put(assemblies, {1, 0, 0, 0, 0, 0});  // invalid
    o.put(roster, {0x14, 1, 3, assemblies, info});
    o.put(toc, {0x10, static_cast<u32>(toc_entries.size()), entries, 2});
    o.put(head, {0x78746341, 0x20, 1, total, toc, 0, roster, 0});
    return std::move(o.b);
}

}  // namespace pn
