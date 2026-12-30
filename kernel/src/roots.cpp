// The certificate authorities the host trusts, as Windows' store of third-party roots:
// SOFTWARE\Microsoft\SystemCertificates\AuthRoot\Certificates\<SHA-1>, value Blob. Windows would
// fetch that store's content from Microsoft as it is needed; Android and Linux keep their own up to date.
#include "roots.hpp"

#include <dirent.h>
#include <sys/stat.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <unordered_set>

namespace pn {

namespace {

std::string sha1_hex(const std::string& in) {
    u32 h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    std::string m = in;
    m += '\x80';
    while (m.size() % 64 != 56) m += '\0';
    u64 bits = static_cast<u64>(in.size()) * 8;
    for (int i = 7; i >= 0; --i) m += static_cast<char>(bits >> (8 * i));
    auto rol = [](u32 x, int n) { return x << n | x >> (32 - n); };
    for (size_t at = 0; at < m.size(); at += 64) {
        u32 w[80];
        for (size_t i = 0; i < 16; ++i) {
            u32 x;
            std::memcpy(&x, &m[at + 4 * i], 4);
            w[i] = __builtin_bswap32(x);
        }
        for (size_t i = 16; i < 80; ++i) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        u32 a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (size_t i = 0; i < 80; ++i) {
            u32 f = i < 20 ? (b & c) | (~b & d) : i < 40 ? b ^ c ^ d : i < 60 ? (b & c) | (b & d) | (c & d) : b ^ c ^ d;
            u32 k = i < 20 ? 0x5A827999 : i < 40 ? 0x6ED9EBA1 : i < 60 ? 0x8F1BBCDC : 0xCA62C1D6;
            u32 t = rol(a, 5) + f + e + k + w[i];
            e = d, d = c, c = rol(b, 30), b = a, a = t;
        }
        h[0] += a, h[1] += b, h[2] += c, h[3] += d, h[4] += e;
    }
    char out[41];
    std::snprintf(out, sizeof out, "%08X%08X%08X%08X%08X", h[0], h[1], h[2], h[3], h[4]);
    return out;
}

// Appends every PEM CERTIFICATE block in `pem`, deduplicated by SHA-1 thumbprint.
void parse_pem(const std::string& pem, std::vector<Root>& roots, std::unordered_set<std::string>& seen) {
    static constexpr char kBegin[] = "-----BEGIN CERTIFICATE-----";
    static constexpr char kEnd[] = "-----END CERTIFICATE-----";
    size_t pos = 0;
    while (true) {
        size_t at = pem.find(kBegin, pos);
        if (at == std::string::npos) break;
        at += sizeof(kBegin) - 1;
        size_t end = pem.find(kEnd, at);
        if (end == std::string::npos) break;
        for (size_t next; (next = pem.find(kBegin, at)) != std::string::npos && next < end;)
            at = next + sizeof(kBegin) - 1;
        pos = end + sizeof(kEnd) - 1;

        std::string der;
        der.reserve((end - at) * 3 / 4);
        u32 have = 0, bits = 0;
        for (; at < end; ++at) {
            char ch = pem[at];
            if (ch == '=') break;
            int v = ch >= 'A' && ch <= 'Z' ? ch - 'A' : ch >= 'a' && ch <= 'z' ? ch - 'a' + 26
                  : ch >= '0' && ch <= '9' ? ch - '0' + 52 : ch == '+' ? 62 : ch == '/' ? 63 : -1;
            if (v < 0) continue;
            bits = (bits << 6) | static_cast<u32>(v);
            if ((have += 6) >= 8) der += static_cast<char>(bits >> (have -= 8));
        }
        if (der.empty() || static_cast<u8>(der[0]) != 0x30) continue;

        std::string name = sha1_hex(der);
        if (!seen.insert(name).second) continue;

        // A serialized store element: {property id, encoding, size, data}; 32 is the certificate.
        u32 head[3] = {32, 1, static_cast<u32>(der.size())};
        Root r;
        r.name = std::move(name);
        r.blob.reserve(sizeof(head) + der.size());
        r.blob.assign(reinterpret_cast<const u8*>(head), reinterpret_cast<const u8*>(head) + sizeof(head));
        r.blob.insert(r.blob.end(), der.begin(), der.end());
        roots.push_back(std::move(r));
    }
}

void load_file(const std::string& path, std::vector<Root>& roots, std::unordered_set<std::string>& seen) {
    struct stat st {};
    if (stat(path.c_str(), &st) != 0 || S_ISDIR(st.st_mode)) return;
    std::ifstream f(path, std::ios::binary);
    if (!f) return;
    std::ostringstream text;
    text << f.rdbuf();
    parse_pem(text.str(), roots, seen);
}

void load_dir(const std::string& dir, std::vector<Root>& roots, std::unordered_set<std::string>& seen) {
    DIR* d = opendir(dir.c_str());
    if (!d) return;
    const bool slash = !dir.empty() && dir.back() == '/';
    while (dirent* e = readdir(d)) {
        if (e->d_name[0] == '.') continue;
        std::string path = slash ? (dir + e->d_name) : (dir + "/" + e->d_name);
        struct stat st {};
        if (stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) continue;
        std::ifstream f(path, std::ios::binary);
        if (!f) continue;
        std::ostringstream text;
        text << f.rdbuf();
        parse_pem(text.str(), roots, seen);
    }
    closedir(d);
}

}  // namespace

std::vector<Root> host_roots() {
    std::vector<Root> roots;
    std::unordered_set<std::string> seen;

    if (const char* env = std::getenv("SSL_CERT_FILE"); env && *env) load_file(env, roots, seen);
    if (const char* env = std::getenv("SSL_CERT_DIR"); env && *env) {
        std::string dirs = env;
        size_t start = 0;
        while (start <= dirs.size()) {
            size_t sep = dirs.find(':', start);
            std::string dir = dirs.substr(start, sep == std::string::npos ? std::string::npos : sep - start);
            if (!dir.empty()) load_dir(dir, roots, seen);
            if (sep == std::string::npos) break;
            start = sep + 1;
        }
    }
    if (!roots.empty()) return roots;

    // Android system CA directories.
    for (const char* dir : {"/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"}) {
        load_dir(dir, roots, seen);
        if (!roots.empty()) return roots;
    }

    // Linux / BSD / macOS CA bundles.
    for (const char* bundle : {
             "/etc/ssl/certs/ca-certificates.crt",                 // Debian / Ubuntu / Alpine / PVE
             "/etc/pki/tls/certs/ca-bundle.crt",                   // RHEL / Fedora / openEuler / CentOS
             "/etc/ssl/ca-bundle.pem",                             // openSUSE
             "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",  // RHEL / Fedora / openEuler
             "/etc/ssl/cert.pem",                                  // Alpine / macOS / BSD
         }) {
        load_file(bundle, roots, seen);
        if (!roots.empty()) return roots;
    }

    // Fallback CA directory when no bundle file is present.
    load_dir("/etc/ssl/certs", roots, seen);
    return roots;
}

}  // namespace pn
