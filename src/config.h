#pragma once
// Loads cheatblock.ini (see the sample file in the project root).

#include <string>
#include <vector>

enum class WebMode {
    Off,        // no website filtering
    Allowlist,  // block ALL internet except [allow_hosts]
    Blocklist,  // allow internet, block only [block_hosts]
};

// Allowlist exception by protocol + remote port(s), optionally for one app only.
// Needed for WebRTC media (LiveKit etc.), whose servers are given to the
// browser as raw IP addresses rather than hostnames.
struct PortRule {
    unsigned char protocol = 0;  // IPPROTO_TCP (6) or IPPROTO_UDP (17)
    unsigned short portLow = 0;
    unsigned short portHigh = 0;
    std::wstring appPath;        // empty = any app
};

// Allowlist exception for a whole CIDR block, for services such as S3 whose
// DNS hands out a different address on almost every lookup.
struct IpRange {
    bool v6 = false;
    unsigned char addr[16] = {};  // network byte order (first 4 bytes for IPv4)
    unsigned char prefix = 0;
    std::wstring text;            // original "a.b.c.d/n", for logging
};

struct Config {
    WebMode webMode = WebMode::Allowlist;
    int refreshSeconds = 60;    // re-resolve hosts this often (0 = never)
    int killIntervalMs = 1000;  // how often [kill_apps] is enforced

    std::vector<std::wstring> allowHosts;
    std::vector<std::wstring> blockHosts;
    std::vector<PortRule> allowPorts;         // allowlist mode only
    std::vector<IpRange> allowRanges;         // allowlist mode only
    std::vector<std::wstring> allowAppPaths;  // allowlist mode only; exes left fully online
    std::vector<std::wstring> blockAppPaths;  // full exe paths; cut off from the network
    std::vector<std::wstring> killApps;       // exe names; closed whenever they run
};

// Path of cheatblock.ini next to the running exe.
std::wstring DefaultConfigPath();

#ifndef _WIN32
// wchar_t <-> UTF-8 for POSIX APIs (wchar_t is UTF-32 on macOS).
std::string ToUtf8(const std::wstring& s);
std::wstring FromUtf8(const std::string& s);
#endif

bool LoadConfig(const std::wstring& path, Config& cfg, std::wstring& error);

// Same, for config text that did not come from a file (e.g. downloaded from
// the session server). sourceName is used in error messages.
bool LoadConfigFromText(const std::wstring& text, const std::wstring& sourceName, Config& cfg,
                        std::wstring& error);

const wchar_t* WebModeName(WebMode mode);
