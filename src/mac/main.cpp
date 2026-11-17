// CheatBlock for macOS - block websites and applications.
//
//   sudo ./cheatblock [--dry-run] [path/to/cheatblock.ini]
//   sudo ./cheatblock --cleanup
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

#include <errno.h>
#include <locale.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>
#include <string>

#include "../config.h"
#include "../log.h"
#include "app_killer.h"
#include "pf_blocker.h"

namespace {

volatile sig_atomic_t g_stop = 0;

void OnSignal(int) { g_stop = 1; }

void InstallSignalHandlers() {
    struct sigaction sa = {};
    sa.sa_handler = OnSignal;  // no SA_RESTART: poll() returns EINTR at once
    sigemptyset(&sa.sa_mask);
    for (int s : { SIGINT, SIGTERM, SIGHUP, SIGQUIT }) sigaction(s, &sa, nullptr);
    signal(SIGPIPE, SIG_IGN);
}

uint64_t NowMs() {
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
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
            L"  config.ini  defaults to cheatblock.ini next to the binary\n");
}

// Waits up to timeoutMs for a signal or Enter. Returns true when it is time to stop.
bool WaitForStop(int timeoutMs, bool& watchStdin) {
    pollfd fd = { STDIN_FILENO, POLLIN, 0 };
    int r = poll(&fd, watchStdin ? 1 : 0, timeoutMs);
    if (g_stop) return true;
    if (r > 0 && (fd.revents & (POLLIN | POLLHUP))) {
        char buf[256];
        ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
        if (n <= 0) {
            watchStdin = false;  // EOF / not interactive: only signals stop us
        } else {
            for (ssize_t i = 0; i < n; ++i)
                if (buf[i] == '\n') return true;
        }
    }
    return false;
}

}  // namespace

int main(int argc, char** argv) {
    setlocale(LC_ALL, "");
    if (MB_CUR_MAX == 1) setlocale(LC_CTYPE, "en_US.UTF-8");  // so wprintf can print non-ASCII

    bool dryRun = false, cleanup = false;
    std::wstring path;
    for (int i = 1; i < argc; ++i) {
        std::wstring a = FromUtf8(argv[i]);
        if (a == L"--dry-run" || a == L"-n") {
            dryRun = true;
        } else if (a == L"--cleanup") {
            cleanup = true;
        } else if (a == L"--help" || a == L"-h") {
            PrintUsage();
            return 0;
        } else if (path.empty() && !a.empty() && a[0] != L'-') {
            path = a;
        } else {
            PrintUsage();
            return 1;
        }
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

    PfBlocker net;
    const auto* hosts = ActiveHosts(cfg);
    bool permit = (cfg.webMode == WebMode::Allowlist);

    if (hosts) {
        if (!net.Open(err) || !net.Install(cfg, err)) {
            Log(L"ERROR: could not install network filters: %ls", err.c_str());
            net.Close();
            return 1;
        }
        Log(L"Resolving %zu host(s)...", hosts->size());
        int n = net.SyncHosts(*hosts, permit);
        if (n < 0 || (permit && n == 0 && cfg.allowRanges.empty())) {
            // Never leave the machine locked down with nothing reachable.
            Log(L"ERROR: %ls - lifting all filters.",
                n < 0 ? L"filter installation failed" : L"none of the allowed hosts resolved");
            net.Close();
            return 1;
        }
    } else if (!cfg.blockAppPaths.empty()) {
        Log(L"WARNING: [block_apps_network] is not supported on macOS - %zu app(s) keep their "
            L"network access (list them in [kill_apps] to close them instead)",
            cfg.blockAppPaths.size());
    }

    AppKiller killer(cfg.killApps);
    if (!killer.Empty()) killer.Sweep();

    Log(L"CheatBlock ACTIVE (%zu pf rule(s), %zu host address(es)). Press ENTER or Ctrl+C to stop.",
        net.RuleCount(), net.AddressCount());

    const int tickMs = killer.Empty() ? 1000 : cfg.killIntervalMs;
    uint64_t nextRefresh = NowMs() + cfg.refreshSeconds * 1000ULL;
    bool watchStdin = true;

    while (!WaitForStop(tickMs, watchStdin)) {
        if (!killer.Empty()) killer.Sweep();
        if (hosts && cfg.refreshSeconds > 0 && NowMs() >= nextRefresh) {
            if (net.SyncHosts(*hosts, permit) > 0)
                Log(L"Picked up new addresses (%zu total).", net.AddressCount());
            nextRefresh = NowMs() + cfg.refreshSeconds * 1000ULL;
        }
    }

    net.Close();  // empties the pf anchor and releases our pf reference
    Log(L"CheatBlock stopped. All blocks lifted.");
    return 0;
}
