// CheatBlock - block websites and applications on Windows.
//
//   cheatblock.exe [--dry-run] [path\to\cheatblock.ini]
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
#include "log.h"
#include "net_blocker.h"

#pragma comment(lib, "advapi32.lib")

namespace {

HANDLE g_stop = nullptr;

BOOL WINAPI OnConsoleCtrl(DWORD) {
    SetEvent(g_stop);
    return TRUE;
}

// Enter on the console stops CheatBlock. If stdin isn't interactive (EOF),
// only Ctrl+C / closing the window / killing the process stops it.
DWORD WINAPI WatchStdin(void*) {
    for (;;) {
        wint_t c = getwchar();
        if (c == WEOF) return 0;
        if (c == L'\n') break;
    }
    SetEvent(g_stop);
    return 0;
}

bool IsElevated() {
    BOOL elevated = FALSE;
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        TOKEN_ELEVATION e;
        DWORD sz = sizeof(e);
        if (GetTokenInformation(token, TokenElevation, &e, sizeof(e), &sz))
            elevated = e.TokenIsElevated;
        CloseHandle(token);
    }
    return elevated == TRUE;
}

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
            L"  --dry-run   validate the config and show what would be blocked\n"
            L"  config.ini  defaults to cheatblock.ini next to the exe\n");
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    bool dryRun = false;
    std::wstring path;
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--dry-run" || a == L"-n") {
            dryRun = true;
        } else if (a == L"--help" || a == L"-h" || a == L"/?") {
            PrintUsage();
            return 0;
        } else if (path.empty() && a[0] != L'-') {
            path = a;
        } else {
            PrintUsage();
            return 1;
        }
    }
    if (path.empty()) path = DefaultConfigPath();

    Config cfg;
    std::wstring err;
    if (!LoadConfig(path, cfg, err)) {
        fwprintf(stderr, L"Config error: %ls\n", err.c_str());
        return 1;
    }
    PrintSummary(path, cfg);

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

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

    g_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    SetConsoleCtrlHandler(OnConsoleCtrl, TRUE);

    NetBlocker net;
    const auto* hosts = ActiveHosts(cfg);
    bool permit = (cfg.webMode == WebMode::Allowlist);

    if (hosts || !cfg.blockAppPaths.empty()) {
        DWORD r = net.Open();
        if (r == ERROR_SUCCESS) r = net.Install(cfg);
        if (r != ERROR_SUCCESS) {
            Log(L"ERROR: could not install network filters (0x%08X)", r);
            WSACleanup();
            return 1;
        }
        if (hosts) {
            Log(L"Resolving %zu host(s)...", hosts->size());
            int n = net.SyncHosts(*hosts, permit);
            if (n < 0 || (permit && n == 0 && cfg.allowRanges.empty())) {
                // Never leave the machine locked down with nothing reachable.
                Log(L"ERROR: %ls - lifting all filters.",
                    n < 0 ? L"filter installation failed" : L"none of the allowed hosts resolved");
                net.Close();
                WSACleanup();
                return 1;
            }
        }
    }

    AppKiller killer(cfg.killApps);
    if (!killer.Empty()) killer.Sweep();

    Log(L"CheatBlock ACTIVE (%zu network filter(s)). Press ENTER or Ctrl+C to stop.",
        net.FilterCount());
    HANDLE stdinThread = CreateThread(nullptr, 0, WatchStdin, nullptr, 0, nullptr);
    if (stdinThread) CloseHandle(stdinThread);

    const DWORD tickMs = killer.Empty() ? 1000 : static_cast<DWORD>(cfg.killIntervalMs);
    ULONGLONG nextRefresh = GetTickCount64() + cfg.refreshSeconds * 1000ULL;

    while (WaitForSingleObject(g_stop, tickMs) == WAIT_TIMEOUT) {
        if (!killer.Empty()) killer.Sweep();
        if (hosts && cfg.refreshSeconds > 0 && GetTickCount64() >= nextRefresh) {
            if (net.SyncHosts(*hosts, permit) > 0)
                Log(L"Picked up new addresses (%zu filter(s) total).", net.FilterCount());
            nextRefresh = GetTickCount64() + cfg.refreshSeconds * 1000ULL;
        }
    }

    net.Close();  // ends the dynamic session -> all filters removed
    WSACleanup();
    Log(L"CheatBlock stopped. All blocks lifted.");
    return 0;
}
