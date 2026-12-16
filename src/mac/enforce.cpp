#include "enforce.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>

#include "../log.h"
#include "app_killer.h"
#include "pf_blocker.h"

namespace {

volatile sig_atomic_t g_stop = 0;

void OnSignal(int) { g_stop = 1; }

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

// Waits up to timeoutMs for a signal or Enter.
bool WaitForStop(int timeoutMs, bool& watchStdin, StopCause& cause) {
    pollfd fd = { STDIN_FILENO, POLLIN, 0 };
    int r = poll(&fd, watchStdin ? 1 : 0, timeoutMs);
    if (g_stop) { cause = StopCause::Signal; return true; }
    if (r > 0 && (fd.revents & (POLLIN | POLLHUP))) {
        char buf[256];
        ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
        if (n <= 0) {
            watchStdin = false;  // EOF / not interactive: only signals stop us
        } else {
            for (ssize_t i = 0; i < n; ++i)
                if (buf[i] == '\n') { cause = StopCause::Stdin; return true; }
        }
    }
    return false;
}

}  // namespace

void InstallSignalHandlers() {
    struct sigaction sa = {};
    sa.sa_handler = OnSignal;  // no SA_RESTART: poll() returns EINTR at once
    sigemptyset(&sa.sa_mask);
    for (int s : { SIGINT, SIGTERM, SIGHUP, SIGQUIT }) sigaction(s, &sa, nullptr);
    signal(SIGPIPE, SIG_IGN);
}

bool Enforce(const Config& cfg, const EnforceHooks& hooks, StopCause& cause, std::wstring& error) {
    PfBlocker net;
    const auto* hosts = ActiveHosts(cfg);
    bool permit = (cfg.webMode == WebMode::Allowlist);

    if (hosts) {
        if (!net.Open(error) || !net.Install(cfg, error)) {
            net.Close();
            return false;
        }
        Log(L"Resolving %zu host(s)...", hosts->size());
        int n = net.SyncHosts(*hosts, permit);
        if (n < 0 || (permit && n == 0 && cfg.allowRanges.empty())) {
            // Never leave the machine locked down with nothing reachable.
            error = n < 0 ? L"filter installation failed" : L"none of the allowed hosts resolved";
            net.Close();
            return false;
        }
    } else if (!cfg.blockAppPaths.empty()) {
        Log(L"WARNING: [block_apps_network] is not supported on macOS - %zu app(s) keep their "
            L"network access (list them in [kill_apps] to close them instead)",
            cfg.blockAppPaths.size());
    }

    AppKiller killer(cfg.killApps);
    if (!killer.Empty()) killer.Sweep();

    Log(L"CheatBlock ACTIVE (%zu pf rule(s), %zu host address(es)).", net.RuleCount(),
        net.AddressCount());
    if (hooks.onActive) hooks.onActive(net.RuleCount(), net.AddressCount());
    if (hooks.stdinStops) Log(L"Press ENTER or Ctrl+C to stop.");

    int tickMs = killer.Empty() ? 1000 : cfg.killIntervalMs;
    if (hooks.onTick && tickMs > 1000) tickMs = 1000;  // keep heartbeats on time
    uint64_t nextRefresh = NowMs() + cfg.refreshSeconds * 1000ULL;
    bool watchStdin = hooks.stdinStops;

    cause = StopCause::Hook;
    while (!WaitForStop(tickMs, watchStdin, cause)) {
        if (!killer.Empty()) killer.Sweep();
        if (hosts && cfg.refreshSeconds > 0 && NowMs() >= nextRefresh) {
            if (net.SyncHosts(*hosts, permit) > 0)
                Log(L"Picked up new addresses (%zu total).", net.AddressCount());
            nextRefresh = NowMs() + cfg.refreshSeconds * 1000ULL;
        }
        if (hooks.onTick && !hooks.onTick()) {
            cause = StopCause::Hook;
            break;
        }
    }

    net.Close();  // empties the pf anchor and releases our pf reference
    Log(L"All blocks lifted.");
    return true;
}
