#include "session.h"

#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../config.h"
#include "../log.h"
#include "enforce.h"
#include "http.h"

#ifndef CB_SERVER_URL
#define CB_SERVER_URL "http://127.0.0.1:8000"  // build.sh passes -DCB_SERVER_URL=...
#endif

extern char** environ;

namespace {

// Must match packaging/macos/scripts/postinstall and build.sh.
const char kInstallDir[] = "/Library/Application Support/CheatBlock";
const char kBinary[] = "/Library/Application Support/CheatBlock/cheatblock";
const char kPlist[] = "/Library/LaunchDaemons/com.cheatblock.session.plist";
const char kLabel[] = "com.cheatblock.session";
const char kPkgId[] = "com.cheatblock.session";

const char kVersion[] = "1.0";
const uint64_t kHeartbeatMs = 5000;
const uint64_t kUnreachableMs = 90 * 1000;
const uint64_t kMaxSessionMs = 6ULL * 3600 * 1000;
const long kRequestTimeoutMs = 5000;

uint64_t NowMs() {
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

std::string Endpoint(const SessionArgs& a, const char* what) {
    return a.server + "/api/cheatblock/agent/" + a.token + "/" + what;
}

std::string HostName() {
    char buf[256] = {};
    return gethostname(buf, sizeof(buf) - 1) == 0 ? buf : "";
}

bool SessionClosed(const HttpResult& r) { return r.status == 404 || r.status == 410; }

HttpResult Report(const SessionArgs& a, const char* event, const std::string& detail) {
    FormFields form = {
        { "event", event },
        { "detail", detail },
        { "pid", std::to_string(getpid()) },
        { "host", HostName() },
        { "os", "macos" },
        { "version", kVersion },
    };
    HttpResult r = HttpRequest(Endpoint(a, "event"), form, kRequestTimeoutMs);
    if (r.status == 0)
        Log(L"WARNING: could not report '%s' to %s: %s", event, a.server.c_str(), r.error.c_str());
    return r;
}

// Runs a program detached (new session, not waited for).
void SpawnDetached(const std::vector<std::string>& args) {
    std::vector<char*> argv;
    for (const auto& s : args) argv.push_back(const_cast<char*>(s.c_str()));
    argv.push_back(nullptr);
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID);
    pid_t pid;
    posix_spawn(&pid, argv[0], nullptr, &attr, argv.data(), environ);
    posix_spawnattr_destroy(&attr);
}

void RunAndWait(const std::vector<std::string>& args) {
    std::vector<char*> argv;
    for (const auto& s : args) argv.push_back(const_cast<char*>(s.c_str()));
    argv.push_back(nullptr);
    pid_t pid;
    if (posix_spawn(&pid, argv[0], nullptr, nullptr, argv.data(), environ) == 0) {
        int status;
        waitpid(pid, &status, 0);
    }
}

// Removes every trace of the session install. The launchd job is unloaded
// last, by a detached shell, after this process has exited.
void RemoveSelf(const SessionArgs& a) {
    if (!a.pkgPath.empty()) unlink(a.pkgPath.c_str());
    unlink(kBinary);  // fine while running: the file is freed when we exit
    rmdir(kInstallDir);
    unlink(kPlist);
    RunAndWait({ "/usr/sbin/pkgutil", "--forget", kPkgId });
    SpawnDetached({ "/bin/sh", "-c",
                    std::string("sleep 2; /bin/launchctl bootout system/") + kLabel + " 2>/dev/null" });
    Log(L"Removed CheatBlock from this Mac.");
}

}  // namespace

std::string DefaultServerUrl() { return CB_SERVER_URL; }

int RunSession(const SessionArgs& args) {
    SessionArgs a = args;
    while (!a.server.empty() && a.server.back() == '/') a.server.pop_back();
    if (geteuid() != 0) {
        fwprintf(stderr, L"ERROR: session mode runs as root (started by the installer).\n");
        return 1;
    }
    InstallSignalHandlers();
    Log(L"CheatBlock session %s, server %s", a.token.c_str(), a.server.c_str());

    // The installer just ran, so the network may need a moment: retry ~30 s.
    HttpResult r;
    for (int i = 0; i < 6; ++i) {
        r = Report(a, "launched", "");
        if (r.status != 0) break;
        sleep(5);
    }
    if (SessionClosed(r)) {
        Log(L"This session has already ended or expired.");
        RemoveSelf(a);
        return 1;
    }
    if (!r.Ok()) {
        Log(L"ERROR: cannot reach the exam server (%s).", r.status ? std::to_string(r.status).c_str() : r.error.c_str());
        RemoveSelf(a);
        return 1;
    }

    r = HttpRequest(Endpoint(a, "config"), {}, kRequestTimeoutMs);
    if (!r.Ok()) {
        if (!SessionClosed(r) && r.status)
            Report(a, "failed", "config download failed: HTTP " + std::to_string(r.status));
        RemoveSelf(a);
        return 1;
    }
    Config cfg;
    std::wstring err;
    if (!LoadConfigFromText(FromUtf8(r.body), L"session config", cfg, err)) {
        Log(L"ERROR: %ls", err.c_str());
        Report(a, "failed", "invalid session config: " + ToUtf8(err));
        RemoveSelf(a);
        return 1;
    }

    bool serverStop = false, unreachable = false, tooLong = false;
    const uint64_t start = NowMs();
    uint64_t nextBeat = 0, lastContact = start;
    size_t filters = 0;

    EnforceHooks hooks;
    hooks.stdinStops = false;
    hooks.onActive = [&](size_t rules, size_t addresses) {
        filters = rules + addresses;
        Report(a, "active", std::to_string(rules) + " pf rule(s), " + std::to_string(addresses) +
                                " host address(es)");
        lastContact = NowMs();
        nextBeat = lastContact + kHeartbeatMs;
    };
    hooks.onTick = [&]() {
        uint64_t now = NowMs();
        if (now - start > kMaxSessionMs) { tooLong = true; return false; }
        if (now < nextBeat) return true;
        nextBeat = now + kHeartbeatMs;

        HttpResult hb = HttpRequest(Endpoint(a, "heartbeat"), { { "filters", std::to_string(filters) } },
                                    kRequestTimeoutMs);
        if (hb.Ok()) {
            lastContact = now;
            if (hb.body.rfind("stop", 0) == 0) { serverStop = true; return false; }
            return true;
        }
        if (SessionClosed(hb)) { serverStop = true; return false; }
        if (now - lastContact > kUnreachableMs) { unreachable = true; return false; }
        return true;
    };

    StopCause cause;
    if (!Enforce(cfg, hooks, cause, err)) {
        Log(L"ERROR: %ls", err.c_str());
        Report(a, "failed", ToUtf8(err));
        RemoveSelf(a);
        return 1;
    }

    if (cause != StopCause::Hook) {
        Report(a, "closed_by_user", "CheatBlock was quit (Activity Monitor or launchctl)");
    } else if (serverStop) {
        Report(a, "stopped", "ended by the server; blocks lifted, CheatBlock removed");
    } else if (unreachable) {
        Report(a, "server_unreachable", "no contact with the server for 90 s; blocks lifted");
    } else if (tooLong) {
        Report(a, "stopped", "maximum session length reached; blocks lifted");
    }
    RemoveSelf(a);
    return 0;
}
