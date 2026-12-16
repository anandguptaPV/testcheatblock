// CheatBlock for macOS - block websites and applications.
//
//   sudo ./cheatblock [--dry-run] [path/to/cheatblock.ini]
//   sudo ./cheatblock --cleanup
//   cheatblock --session <token> [--server <url>] [--pkg <path>]   (session mode, see session.h)
//
// Web filtering (pf, see pf_blocker.h):
//   allowlist  every website / app is cut off except the hosts listed
//   blocklist  normal internet, but the listed hosts are blocked
// App blocking:
//   [kill_apps]  listed apps are closed whenever they start
//   ([block_apps_network] and [allow_apps] need per-app filtering, which pf
//    cannot do - they are reported and skipped on macOS)
//
// Blocks are lifted when CheatBlock exits: Enter, Ctrl+C, closing the
// terminal, kill, and (through a watchdog process) kill -9 or a crash.
// Requires root, except for --dry-run.

#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <wchar.h>
#include <string>

#include "../config.h"
#include "../log.h"
#include "app_killer.h"
#include "enforce.h"
#include "http.h"
#include "pf_blocker.h"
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
    wprintf(L"CheatBlock (macOS)\n");
    wprintf(L"  config        %ls\n", path.c_str());
    wprintf(L"  web mode      %ls (%zu host(s))\n", WebModeName(cfg.webMode),
            hosts ? hosts->size() : 0);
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
    if (cfg.webMode == WebMode::Allowlist && !cfg.allowRanges.empty()) {
        wprintf(L"\nIP ranges that would be allowed: %zu\n", cfg.allowRanges.size());
        for (const auto& r : cfg.allowRanges) wprintf(L"  %ls\n", r.text.c_str());
    }
    if (cfg.webMode == WebMode::Allowlist && !cfg.allowPorts.empty()) {
        wprintf(L"\nPorts that would stay open (any address, ALL apps on macOS):\n");
        for (const auto& p : cfg.allowPorts)
            wprintf(L"  %ls %u-%u\n", p.protocol == 6 ? L"tcp" : L"udp", p.portLow, p.portHigh);
    }

    bool unsupported = (cfg.webMode == WebMode::Allowlist && !cfg.allowAppPaths.empty()) ||
                       !cfg.blockAppPaths.empty();
    if (unsupported) {
        wprintf(L"\nNOT supported on macOS (pf cannot filter by app) - would be skipped:\n");
        if (cfg.webMode == WebMode::Allowlist)
            for (const auto& p : cfg.allowAppPaths) wprintf(L"  [allow_apps]         %ls\n", p.c_str());
        for (const auto& p : cfg.blockAppPaths) wprintf(L"  [block_apps_network] %ls\n", p.c_str());
    }

    if (!cfg.killApps.empty()) {
        AppKiller killer(cfg.killApps);
        wprintf(L"\nApps that would be closed:\n");
        for (const auto& n : killer.Names()) wprintf(L"  %ls\n", n.c_str());
        auto running = killer.FindRunning();
        wprintf(L"Currently running matches: %zu%ls\n", running.size(),
                geteuid() == 0 ? L"" : L" (run with sudo to see other users' processes)");
        for (const auto& p : running)
            wprintf(L"  %ls (pid %d)\n", p.exe.c_str(), static_cast<int>(p.pid));
    }
    wprintf(L"\nDry run only - nothing was changed.\n");
    return 0;
}

void PrintUsage() {
    wprintf(L"Usage: sudo ./cheatblock [--dry-run] [config.ini]\n"
            L"       sudo ./cheatblock --cleanup\n"
            L"  --dry-run   validate the config and show what would be blocked\n"
            L"  --cleanup   remove rules left behind if CheatBlock was force-killed\n"
            L"  config.ini  defaults to cheatblock.ini next to the binary\n"
            L"  --session   run an exam session from the server (started by the .pkg installer)\n"
            L"  --server    session server, default %s\n",
            DefaultServerUrl().c_str());
}

}  // namespace

int main(int argc, char** argv) {
    setlocale(LC_ALL, "");
    if (MB_CUR_MAX == 1) setlocale(LC_CTYPE, "en_US.UTF-8");  // so wprintf can print non-ASCII

    bool dryRun = false, cleanup = false;
    std::wstring path;
    std::string token, server, pkg;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--dry-run" || a == "-n") {
            dryRun = true;
        } else if (a == "--cleanup") {
            cleanup = true;
        } else if (a == "--session" && i + 1 < argc) {
            token = argv[++i];
        } else if (a == "--server" && i + 1 < argc) {
            server = argv[++i];
        } else if (a == "--pkg" && i + 1 < argc) {
            pkg = argv[++i];
        } else if (a == "--help" || a == "-h") {
            PrintUsage();
            return 0;
        } else if (path.empty() && !a.empty() && a[0] != '-') {
            path = FromUtf8(a);
        } else {
            PrintUsage();
            return 1;
        }
    }

    if (!token.empty()) {
        HttpInit();
        SessionArgs s;
        s.token = token;
        s.server = server.empty() ? DefaultServerUrl() : server;
        s.pkgPath = pkg;
        return RunSession(s);
    }

    if (cleanup) {
        if (geteuid() != 0) {
            fwprintf(stderr, L"ERROR: run with sudo.\n");
            return 1;
        }
        std::wstring out;
        bool ok = PfBlocker::Cleanup(out);
        wprintf(ok ? L"CheatBlock pf rules removed.\n" : L"Cleanup failed: %ls\n", out.c_str());
        return ok ? 0 : 1;
    }

    if (path.empty()) path = DefaultConfigPath();

    Config cfg;
    std::wstring err;
    if (!LoadConfig(path, cfg, err)) {
        fwprintf(stderr, L"Config error: %ls\n", err.c_str());
        return 1;
    }
    PrintSummary(path, cfg);

    if (dryRun) return DryRun(cfg);

    if (geteuid() != 0) {
        fwprintf(stderr, L"ERROR: CheatBlock needs root. Run it with sudo.\n");
        return 1;
    }

    InstallSignalHandlers();
    EnforceHooks hooks;  // Enter / Ctrl+C stop it
    StopCause cause;
    if (!Enforce(cfg, hooks, cause, err)) {
        Log(L"ERROR: could not install network filters: %ls", err.c_str());
        return 1;
    }
    Log(L"CheatBlock stopped.");
    return 0;
}
