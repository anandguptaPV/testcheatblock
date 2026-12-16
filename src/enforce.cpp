#include "enforce.h"

#include <stdio.h>

#include "app_blocker.h"
#include "log.h"
#include "net_blocker.h"

#pragma comment(lib, "advapi32.lib")

namespace {

HANDLE g_stop = nullptr;  // set by the console handler or Enter
HANDLE g_done = nullptr;  // set by ShutdownComplete()
volatile LONG g_consoleStop = 0;

BOOL WINAPI OnConsoleCtrl(DWORD type) {
    InterlockedExchange(&g_consoleStop, 1);
    SetEvent(g_stop);
    // For these, Windows ends the process as soon as the handler returns.
    // Hold it open so cleanup and the final report to the server can finish.
    if (type == CTRL_CLOSE_EVENT || type == CTRL_LOGOFF_EVENT || type == CTRL_SHUTDOWN_EVENT)
        WaitForSingleObject(g_done, 4500);
    return TRUE;
}

// Enter on the console stops enforcement. If stdin isn't interactive (EOF),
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

const std::vector<std::wstring>* ActiveHosts(const Config& cfg) {
    switch (cfg.webMode) {
        case WebMode::Allowlist: return &cfg.allowHosts;
        case WebMode::Blocklist: return &cfg.blockHosts;
        default:                 return nullptr;
    }
}

}  // namespace

void InstallConsoleHandler() {
    if (!g_stop) g_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_done) g_done = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    SetConsoleCtrlHandler(OnConsoleCtrl, TRUE);
}

void ShutdownComplete() {
    if (g_done) SetEvent(g_done);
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

bool Enforce(const Config& cfg, const EnforceHooks& hooks, StopCause& cause, std::wstring& error) {
    InstallConsoleHandler();

    NetBlocker net;
    const auto* hosts = ActiveHosts(cfg);
    bool permit = (cfg.webMode == WebMode::Allowlist);

    if (hosts || !cfg.blockAppPaths.empty()) {
        DWORD r = net.Open();
        if (r == ERROR_SUCCESS) r = net.Install(cfg);
        if (r != ERROR_SUCCESS) {
            wchar_t buf[64];
            swprintf_s(buf, L"could not install network filters (0x%08X)", r);
            error = buf;
            return false;
        }
        if (hosts) {
            Log(L"Resolving %zu host(s)...", hosts->size());
            int n = net.SyncHosts(*hosts, permit);
            if (n < 0 || (permit && n == 0 && cfg.allowRanges.empty())) {
                // Never leave the machine locked down with nothing reachable.
                error = n < 0 ? L"filter installation failed"
                              : L"none of the allowed hosts resolved";
                net.Close();
                return false;
            }
        }
    }

    AppKiller killer(cfg.killApps);
    if (!killer.Empty()) killer.Sweep();

    Log(L"CheatBlock ACTIVE (%zu network filter(s)).", net.FilterCount());
    if (hooks.onActive) hooks.onActive(net.FilterCount());

    HANDLE stdinThread = nullptr;
    if (hooks.stdinStops) {
        Log(L"Press ENTER or Ctrl+C to stop.");
        stdinThread = CreateThread(nullptr, 0, WatchStdin, nullptr, 0, nullptr);
    }

    // Tick at most once a second so session heartbeats stay on time.
    DWORD tickMs = killer.Empty() ? 1000 : static_cast<DWORD>(cfg.killIntervalMs);
    if (hooks.onTick && tickMs > 1000) tickMs = 1000;
    ULONGLONG nextRefresh = GetTickCount64() + cfg.refreshSeconds * 1000ULL;

    cause = StopCause::Hook;
    for (;;) {
        if (WaitForSingleObject(g_stop, tickMs) != WAIT_TIMEOUT) {
            cause = g_consoleStop ? StopCause::Console : StopCause::Stdin;
            break;
        }
        if (!killer.Empty()) killer.Sweep();
        if (hosts && cfg.refreshSeconds > 0 && GetTickCount64() >= nextRefresh) {
            if (net.SyncHosts(*hosts, permit) > 0)
                Log(L"Picked up new addresses (%zu filter(s) total).", net.FilterCount());
            nextRefresh = GetTickCount64() + cfg.refreshSeconds * 1000ULL;
        }
        if (hooks.onTick && !hooks.onTick()) {
            cause = StopCause::Hook;
            break;
        }
    }
    if (stdinThread) CloseHandle(stdinThread);

    net.Close();  // ends the dynamic session -> all filters removed
    Log(L"All blocks lifted.");
    return true;
}
