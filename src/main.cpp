// CheatBlock - block websites and applications on Windows.
//
//   cheatblock.exe [--dry-run] [path\to\cheatblock.ini]
//   cheatblock_<token>.exe                        (session mode, see session.h)
//   cheatblock.exe --session <token> [--server <url>]
//
// Web filtering (Windows Filtering Platform):
//   allowlist  every website / app is cut off except the hosts listed
//   blocklist  normal internet, but the listed hosts are blocked
// App blocking:
//   [block_apps_network]  listed exes get no network access at all
//   [kill_apps]           listed exes are closed whenever they start
//
// Everything is undone automatically when CheatBlock exits (Enter, Ctrl+C,
// closing the window, a crash or being killed) because all filters live in a
// WFP dynamic session. Requires Administrator, except for --dry-run.

#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <string>

#include "app_blocker.h"
#include "config.h"
#include "enforce.h"
#include "log.h"
#include "net_blocker.h"
#include "session.h"

namespace {

const std::vector<std::wstring>* ActiveHosts(const Config& cfg) {
    switch (cfg.webMode) {
        case WebMode::Allowlist: return &cfg.allowHosts;
        case WebMode::Blocklist: return &cfg.blockHosts;
        default:                 return nullptr;
    }
}

void PrintSummary(const std::wstring& path, const Config& cfg) {
    const auto* hosts = ActiveHosts(cfg);
    wprintf(L"CheatBlock\n");
    wprintf(L"  config        %ls\n", path.c_str());
    wprintf(L"  web mode      %ls (%zu host(s))\n", WebModeName(cfg.webMode),
            hosts ? hosts->size() : 0);
    wprintf(L"  network-block %zu app(s)\n", cfg.blockAppPaths.size());
    wprintf(L"  auto-close    %zu app(s)\n\n", cfg.killApps.size());
}

int DryRun(const Config& cfg) {
    if (const auto* hosts = ActiveHosts(cfg)) {
        wprintf(L"Hosts that would be %ls:\n",
                cfg.webMode == WebMode::Allowlist ? L"allowed" : L"blocked");
        for (const auto& h : *hosts) {
            auto addrs = Resolve(h);
            wprintf(L"  %-36ls %zu address(es)\n", h.c_str(), addrs.size());
            for (const auto& a : addrs) wprintf(L"      %ls\n", ToString(a).c_str());
        }
    }
    if (cfg.webMode == WebMode::Allowlist && !cfg.allowAppPaths.empty()) {
        wprintf(L"\nApps left FULLY ONLINE (not filtered at all):\n");
        for (const auto& p : cfg.allowAppPaths) {
            bool exists = GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES;
            wprintf(L"  %ls%ls\n", p.c_str(), exists ? L"" : L"   (NOT FOUND - would be skipped)");
        }
    }
    if (cfg.webMode == WebMode::Allowlist && !cfg.allowRanges.empty()) {
        wprintf(L"\nIP ranges that would be allowed: %zu\n", cfg.allowRanges.size());
        for (const auto& r : cfg.allowRanges) wprintf(L"  %ls\n", r.text.c_str());
    }
    if (cfg.webMode == WebMode::Allowlist && !cfg.allowPorts.empty()) {
        wprintf(L"\nPorts that would stay open (any address):\n");
        for (const auto& p : cfg.allowPorts) {
            bool exists = p.appPath.empty() ||
                          GetFileAttributesW(p.appPath.c_str()) != INVALID_FILE_ATTRIBUTES;
            wprintf(L"  %ls %u-%u  %ls%ls\n", p.protocol == 6 ? L"tcp" : L"udp",
                    p.portLow, p.portHigh, p.appPath.empty() ? L"(all apps)" : p.appPath.c_str(),
                    exists ? L"" : L"   (NOT FOUND - would be skipped)");
        }
    }
    if (!cfg.blockAppPaths.empty()) {
        wprintf(L"\nApps that would lose network access:\n");
        for (const auto& p : cfg.blockAppPaths) {
            bool exists = GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES;
            wprintf(L"  %ls%ls\n", p.c_str(), exists ? L"" : L"   (NOT FOUND - would be skipped)");
        }
    }
    if (!cfg.killApps.empty()) {
        AppKiller killer(cfg.killApps);
        wprintf(L"\nApps that would be closed:\n");
        for (const auto& n : killer.Names()) wprintf(L"  %ls\n", n.c_str());
        auto running = killer.FindRunning();
        wprintf(L"Currently running matches: %zu\n", running.size());
        for (const auto& p : running) wprintf(L"  %ls (pid %lu)\n", p.exe.c_str(), p.pid);
    }
    wprintf(L"\nDry run only - nothing was changed.\n");
    return 0;
}

void PrintUsage() {
    wprintf(L"Usage: cheatblock.exe [--dry-run] [config.ini]\n"
            L"       cheatblock.exe --session <token> [--server <url>]\n"
            L"  --dry-run   validate the config and show what would be blocked\n"
            L"  config.ini  defaults to cheatblock.ini next to the exe\n"
            L"  --session   run an exam session from the server (see session.h);\n"
            L"              also used when the exe is named cheatblock_<token>.exe\n"
            L"  --server    session server, default %ls\n",
            DefaultServerUrl().c_str());
}

std::wstring ExePath() {
    wchar_t buf[MAX_PATH * 2] = {};
    GetModuleFileNameW(nullptr, buf, ARRAYSIZE(buf));
    return buf;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    bool dryRun = false, elevated = false;
    std::wstring path, token, server;
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--dry-run" || a == L"-n") {
            dryRun = true;
        } else if (a == L"--help" || a == L"-h" || a == L"/?") {
            PrintUsage();
            return 0;
        } else if (a == L"--session" && i + 1 < argc) {
            token = argv[++i];
        } else if (a == L"--server" && i + 1 < argc) {
            server = argv[++i];
        } else if (a == L"--elevated") {
            elevated = true;
        } else if (path.empty() && a[0] != L'-') {
            path = a;
        } else {
            PrintUsage();
            return 1;
        }
    }

    WSADATA wsa;  // name resolution (GetAddrInfoW) needs Winsock in every mode
    WSAStartup(MAKEWORD(2, 2), &wsa);

    // Session mode: explicit --session, or the exe was downloaded from an exam
    // page as cheatblock_<token>.exe and opened without arguments.
    std::wstring exe = ExePath();
    if (!token.empty() || (argc == 1 && TokenFromExeName(exe, token))) {
        SessionArgs s;
        s.token = token;
        s.server = server.empty() ? DefaultServerUrl() : server;
        s.exePath = exe;
        s.elevated = elevated;
        int rc = RunSession(s);
        WSACleanup();
        return rc;
    }

    if (path.empty()) path = DefaultConfigPath();

    Config cfg;
    std::wstring err;
    if (!LoadConfig(path, cfg, err)) {
        fwprintf(stderr, L"Config error: %ls\n", err.c_str());
        WSACleanup();
        return 1;
    }
    PrintSummary(path, cfg);

    if (dryRun) {
        int rc = DryRun(cfg);
        WSACleanup();
        return rc;
    }

    if (!IsElevated()) {
        fwprintf(stderr, L"ERROR: run CheatBlock from an elevated (Administrator) prompt.\n");
        WSACleanup();
        return 1;
    }

    InstallConsoleHandler();
    EnforceHooks hooks;  // Enter / Ctrl+C stop it
    StopCause cause;
    if (!Enforce(cfg, hooks, cause, err)) {
        Log(L"ERROR: %ls - nothing is blocked.", err.c_str());
        WSACleanup();
        ShutdownComplete();
        return 1;
    }
    WSACleanup();
    Log(L"CheatBlock stopped.");
    ShutdownComplete();
    return 0;
}
