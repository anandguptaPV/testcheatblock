#include "config.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <ctype.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <pwd.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#endif
#include <stdio.h>
#include <cwchar>
#include <cwctype>

namespace {

std::wstring Trim(const std::wstring& s) {
    size_t a = s.find_first_not_of(L" \t\r\n\xFEFF");  // also skip a stray BOM
    if (a == std::wstring::npos) return L"";
    size_t b = s.find_last_not_of(L" \t\r\n");
    return s.substr(a, b - a + 1);
}

std::wstring Lower(std::wstring s) {
    for (auto& c : s) c = static_cast<wchar_t>(towlower(c));
    return s;
}

int ToInt(const std::wstring& s) {
    return static_cast<int>(wcstol(s.c_str(), nullptr, 10));
}

// inet_pton for a wide string; buf must hold 16 bytes.
bool ParseIp(int family, const std::wstring& s, void* buf) {
#ifdef _WIN32
    return InetPtonW(family, s.c_str(), buf) == 1;
#else
    return inet_pton(family, ToUtf8(s).c_str(), buf) == 1;
#endif
}

// Accepts "facebook.com", "https://www.facebook.com/path", "host:443",
// "*.example.com" and reduces each to a bare hostname / IP literal.
std::wstring NormalizeHost(std::wstring s) {
    s = Lower(s);
    size_t p = s.find(L"://");
    if (p != std::wstring::npos) s = s.substr(p + 3);
    p = s.find_first_of(L"/?#");
    if (p != std::wstring::npos) s = s.substr(0, p);
    if (s.size() > 2 && s.front() == L'[' && s.back() == L']') {
        s = s.substr(1, s.size() - 2);  // [IPv6 literal]
    } else if ((p = s.find(L':')) != std::wstring::npos && p == s.rfind(L':')) {
        s = s.substr(0, p);  // exactly one colon -> host:port
    }
    if (s.rfind(L"*.", 0) == 0) s = s.substr(2);
    if (!s.empty() && s.back() == L'.') s.pop_back();
    return s;
}

#ifndef _WIN32
// Home directory of the person who ran CheatBlock (under sudo, not root's).
std::string UserHome() {
    const char* su = getenv("SUDO_USER");
    if (su && *su && geteuid() == 0) {
        if (const passwd* pw = getpwnam(su)) return pw->pw_dir;
    }
    const char* h = getenv("HOME");
    return h ? h : "";
}

// Expands a leading "~" plus $VAR and ${VAR}.
std::wstring ExpandPosix(const std::wstring& in) {
    std::string s = ToUtf8(in), out;
    size_t i = 0;
    if (!s.empty() && s[0] == '~' && (s.size() == 1 || s[1] == '/')) {
        out = UserHome();
        i = 1;
    }
    while (i < s.size()) {
        if (s[i] != '$') { out += s[i++]; continue; }
        size_t start = i + 1, end;
        bool braced = start < s.size() && s[start] == '{';
        if (braced) {
            end = s.find('}', start);
            if (end == std::string::npos) { out += s.substr(i); break; }
            ++start;
        } else {
            end = start;
            while (end < s.size() &&
                   (isalnum(static_cast<unsigned char>(s[end])) || s[end] == '_')) ++end;
        }
        std::string name = s.substr(start, end - start);
        if (name.empty()) { out += s[i++]; continue; }
        if (name == "HOME") out += UserHome();
        else if (const char* v = getenv(name.c_str())) out += v;
        i = braced ? end + 1 : end;
    }
    return FromUtf8(out);
}
#endif

std::wstring NormalizePath(std::wstring s) {
    if (s.size() >= 2 && s.front() == L'"' && s.back() == L'"') s = s.substr(1, s.size() - 2);
#ifdef _WIN32
    wchar_t buf[MAX_PATH * 2];
    DWORD n = ExpandEnvironmentStringsW(s.c_str(), buf, ARRAYSIZE(buf));
    if (n > 0 && n <= ARRAYSIZE(buf)) s = buf;
#else
    s = ExpandPosix(s);
#endif
    return s;
}

// [kill_apps] entry -> the name the app killer matches.
//   Windows: exe file name; ".exe" is appended when there is no extension.
//   macOS:   bare lowercase name; ".exe" / ".app" are dropped so one ini serves
//            both platforms ("discord.exe" matches Discord.app and its helpers).
std::wstring NormalizeAppName(const std::wstring& line) {
    std::wstring name = Lower(line);
#ifdef _WIN32
    if (name.find(L'.') == std::wstring::npos) name += L".exe";
#else
    for (const wchar_t* ext : { L".exe", L".app" }) {
        size_t n = wcslen(ext);
        if (name.size() > n && name.compare(name.size() - n, n, ext) == 0) {
            name.resize(name.size() - n);
            break;
        }
    }
#endif
    return name;
}

bool ParsePort(const std::wstring& s, unsigned short& out) {
    if (s.empty() || s.find_first_not_of(L"0123456789") != std::wstring::npos) return false;
    int v = ToInt(s);
    if (v < 1 || v > 65535) return false;
    out = static_cast<unsigned short>(v);
    return true;
}

bool ParsePortRule(const std::wstring& line, PortRule& rule) {
    size_t sp1 = line.find_first_of(L" \t");
    if (sp1 == std::wstring::npos) return false;
    std::wstring proto = Lower(line.substr(0, sp1));
    std::wstring rest = Trim(line.substr(sp1));
    size_t sp2 = rest.find_first_of(L" \t");
    std::wstring ports = rest.substr(0, sp2);
    std::wstring app = sp2 == std::wstring::npos ? L"" : Trim(rest.substr(sp2));

    if (proto == L"tcp")      rule.protocol = 6;
    else if (proto == L"udp") rule.protocol = 17;
    else return false;

    size_t dash = ports.find(L'-');
    if (dash == std::wstring::npos) {
        if (!ParsePort(ports, rule.portLow)) return false;
        rule.portHigh = rule.portLow;
    } else if (!ParsePort(ports.substr(0, dash), rule.portLow) ||
               !ParsePort(ports.substr(dash + 1), rule.portHigh) ||
               rule.portLow > rule.portHigh) {
        return false;
    }
    if (!app.empty()) rule.appPath = NormalizePath(app);
    return true;
}

// "a.b.c.d/n" or "x:y::/n"; a bare address means a single host.
bool ParseRange(const std::wstring& s, IpRange& range) {
    size_t slash = s.find(L'/');
    std::wstring addr = s.substr(0, slash);
    range.text = s;
    if (ParseIp(AF_INET, addr, range.addr)) {
        range.v6 = false;
        range.prefix = 32;
    } else if (ParseIp(AF_INET6, addr, range.addr)) {
        range.v6 = true;
        range.prefix = 128;
    } else {
        return false;
    }
    if (slash != std::wstring::npos) {
        std::wstring len = s.substr(slash + 1);
        if (len.empty() || len.find_first_not_of(L"0123456789") != std::wstring::npos) return false;
        int n = ToInt(len);
        if (n > range.prefix) return false;
        range.prefix = static_cast<unsigned char>(n);
    }
    return true;
}

// Reads the config as UTF-8 text, one entry per line.
bool ReadLines(const std::wstring& path, std::vector<std::wstring>& lines) {
#ifdef _WIN32
    FILE* fp = nullptr;
    if (_wfopen_s(&fp, path.c_str(), L"r, ccs=UTF-8") != 0 || !fp) return false;
    wchar_t buf[1024];
    while (fgetws(buf, ARRAYSIZE(buf), fp)) lines.push_back(buf);
    fclose(fp);
#else
    FILE* fp = fopen(ToUtf8(path).c_str(), "rb");
    if (!fp) return false;
    std::string data;
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) data.append(buf, n);
    fclose(fp);
    if (data.compare(0, 3, "\xEF\xBB\xBF") == 0) data.erase(0, 3);  // UTF-8 BOM
    size_t start = 0;
    while (start < data.size()) {
        size_t nl = data.find('\n', start);
        if (nl == std::string::npos) nl = data.size();
        lines.push_back(FromUtf8(data.substr(start, nl - start)));
        start = nl + 1;
    }
#endif
    return true;
}

}  // namespace

#ifdef _WIN32
std::wstring DefaultConfigPath() {
    wchar_t exe[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring dir(exe);
    size_t slash = dir.find_last_of(L"\\/");
    return (slash == std::wstring::npos ? L"" : dir.substr(0, slash + 1)) + L"cheatblock.ini";
}
#else
std::wstring DefaultConfigPath() {
    char raw[PATH_MAX * 2] = {};
    uint32_t size = sizeof(raw);
    std::string dir;
    if (_NSGetExecutablePath(raw, &size) == 0) {
        char real[PATH_MAX];
        dir = realpath(raw, real) ? real : raw;
        size_t slash = dir.find_last_of('/');
        dir = slash == std::string::npos ? "" : dir.substr(0, slash + 1);
    }
    return FromUtf8(dir + "cheatblock.ini");
}

std::string ToUtf8(const std::wstring& s) {
    std::string out;
    for (wchar_t wc : s) {
        uint32_t c = static_cast<uint32_t>(wc);
        if (c < 0x80) {
            out += static_cast<char>(c);
        } else if (c < 0x800) {
            out += static_cast<char>(0xC0 | (c >> 6));
            out += static_cast<char>(0x80 | (c & 0x3F));
        } else if (c < 0x10000) {
            out += static_cast<char>(0xE0 | (c >> 12));
            out += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (c & 0x3F));
        } else {
            out += static_cast<char>(0xF0 | (c >> 18));
            out += static_cast<char>(0x80 | ((c >> 12) & 0x3F));
            out += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (c & 0x3F));
        }
    }
    return out;
}

std::wstring FromUtf8(const std::string& s) {
    std::wstring out;
    size_t i = 0;
    while (i < s.size()) {
        unsigned char b = static_cast<unsigned char>(s[i]);
        size_t extra = b < 0x80 ? 0 : (b >> 5) == 0x6 ? 1 : (b >> 4) == 0xE ? 2
                     : (b >> 3) == 0x1E ? 3 : 4;
        if (extra == 4 || i + extra >= s.size() + (extra == 0)) {
            out += L'\xFFFD';  // invalid or truncated sequence
            ++i;
            continue;
        }
        uint32_t c = extra == 0 ? b : (b & (0x3Fu >> extra));
        for (size_t k = 1; k <= extra; ++k)
            c = (c << 6) | (static_cast<unsigned char>(s[i + k]) & 0x3F);
        out += static_cast<wchar_t>(c);
        i += extra + 1;
    }
    return out;
}
#endif

const wchar_t* WebModeName(WebMode mode) {
    switch (mode) {
        case WebMode::Allowlist: return L"allowlist";
        case WebMode::Blocklist: return L"blocklist";
        default:                 return L"off";
    }
}

namespace {

bool ParseLines(const std::vector<std::wstring>& lines, const std::wstring& path, Config& cfg,
                std::wstring& error) {
    std::wstring section;
    int lineNo = 0;
    bool ok = true;

    for (const auto& raw : lines) {
        if (!ok) break;
        ++lineNo;
        std::wstring line = Trim(raw);
        if (line.empty() || line[0] == L'#' || line[0] == L';') continue;

        auto fail = [&](const std::wstring& msg) {
            error = path + L" line " + std::to_wstring(lineNo) + L": " + msg;
            ok = false;
        };

        if (line.front() == L'[' && line.back() == L']') {
            section = Lower(Trim(line.substr(1, line.size() - 2)));
            continue;
        }

        if (section == L"settings") {
            size_t eq = line.find(L'=');
            if (eq == std::wstring::npos) { fail(L"expected key = value"); break; }
            std::wstring key = Lower(Trim(line.substr(0, eq)));
            std::wstring val = Lower(Trim(line.substr(eq + 1)));
            if (key == L"mode") {
                if (val == L"allowlist")      cfg.webMode = WebMode::Allowlist;
                else if (val == L"blocklist") cfg.webMode = WebMode::Blocklist;
                else if (val == L"off")       cfg.webMode = WebMode::Off;
                else fail(L"mode must be allowlist, blocklist or off");
            } else if (key == L"refresh_seconds") {
                cfg.refreshSeconds = ToInt(val);
                if (cfg.refreshSeconds < 0) fail(L"refresh_seconds must be >= 0");
            } else if (key == L"kill_interval_ms") {
                cfg.killIntervalMs = ToInt(val);
                if (cfg.killIntervalMs < 100) fail(L"kill_interval_ms must be >= 100");
            } else {
                fail(L"unknown setting '" + key + L"'");
            }
        } else if (section == L"allow_hosts" || section == L"block_hosts") {
            std::wstring host = NormalizeHost(line);
            if (host.empty()) { fail(L"invalid host"); break; }
            (section == L"allow_hosts" ? cfg.allowHosts : cfg.blockHosts).push_back(host);
        } else if (section == L"allow_ports") {
            // <tcp|udp> <port|low-high> [app path]
            PortRule rule;
            if (!ParsePortRule(line, rule)) {
                fail(L"expected '<tcp|udp> <port or low-high> [optional app path]'");
                break;
            }
            cfg.allowPorts.push_back(rule);
        } else if (section == L"allow_ranges") {
            IpRange range;
            if (!ParseRange(line, range)) { fail(L"expected an IP range like 16.15.192.0/18"); break; }
            cfg.allowRanges.push_back(range);
        } else if (section == L"allow_apps") {
            cfg.allowAppPaths.push_back(NormalizePath(line));
        } else if (section == L"block_apps_network") {
            cfg.blockAppPaths.push_back(NormalizePath(line));
        } else if (section == L"kill_apps") {
            cfg.killApps.push_back(NormalizeAppName(line));
        } else if (section.empty()) {
            fail(L"entry outside of a [section]");
        } else {
            fail(L"unknown section [" + section + L"]");
        }
    }

    if (ok && cfg.webMode == WebMode::Allowlist && cfg.allowHosts.empty()) {
        error = L"mode = allowlist needs at least one host in [allow_hosts]";
        ok = false;
    }
    return ok;
}

}  // namespace

bool LoadConfig(const std::wstring& path, Config& cfg, std::wstring& error) {
    std::vector<std::wstring> lines;
    if (!ReadLines(path, lines)) {
        error = L"cannot open " + path;
        return false;
    }
    return ParseLines(lines, path, cfg, error);
}

bool LoadConfigFromText(const std::wstring& text, const std::wstring& sourceName, Config& cfg,
                        std::wstring& error) {
    std::vector<std::wstring> lines;
    size_t start = 0;
    while (start < text.size()) {
        size_t nl = text.find(L'\n', start);
        if (nl == std::wstring::npos) nl = text.size();
        lines.push_back(text.substr(start, nl - start));
        start = nl + 1;
    }
    return ParseLines(lines, sourceName, cfg, error);
}
