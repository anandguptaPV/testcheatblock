#include "app_killer.h"

#include <errno.h>
#include <libproc.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>
#include <cwctype>

#include "../config.h"
#include "../log.h"

namespace {

// Killing any of these would crash, freeze or log out the session.
const wchar_t* const kProtected[] = {
    L"kernel_task", L"launchd", L"windowserver", L"loginwindow", L"finder", L"dock",
    L"systemuiserver", L"controlcenter", L"coreservicesd", L"configd", L"opendirectoryd",
    L"securityd", L"cfprefsd", L"logd", L"mdnsresponder", L"usereventagent", L"notifyd",
    L"distnoted", L"mds", L"sudo", L"login", L"cheatblock",
};

std::wstring Lower(std::wstring s) {
    for (auto& c : s) c = static_cast<wchar_t>(towlower(c));
    return s;
}

bool IsProtected(const std::wstring& name) {
    for (const wchar_t* p : kProtected)
        if (name == p) return true;
    return false;
}

std::wstring BaseName(const std::wstring& path) {
    size_t slash = path.find_last_of(L'/');
    return slash == std::wstring::npos ? path : path.substr(slash + 1);
}

}  // namespace

AppKiller::AppKiller(const std::vector<std::wstring>& names) : self_(getpid()) {
    for (const auto& n : names) {
        if (IsProtected(n)) Log(L"WARNING: refusing to close system process %ls", n.c_str());
        else names_.push_back(n);
    }
}

std::vector<RunningProcess> AppKiller::FindRunning() const {
    std::vector<RunningProcess> out;
    if (names_.empty()) return out;

    int count = proc_listallpids(nullptr, 0);
    if (count <= 0) return out;
    std::vector<pid_t> pids(static_cast<size_t>(count) + 64);  // room for new processes
    count = proc_listallpids(pids.data(), static_cast<int>(pids.size() * sizeof(pid_t)));
    if (count <= 0) return out;
    pids.resize(static_cast<size_t>(count));

    char buf[PROC_PIDPATHINFO_MAXSIZE];
    for (pid_t pid : pids) {
        if (pid <= 1 || pid == self_) continue;
        if (proc_pidpath(pid, buf, sizeof(buf)) <= 0) continue;
        std::wstring path = FromUtf8(buf);
        std::wstring lower = Lower(path);
        std::wstring base = BaseName(lower);
        if (IsProtected(base)) continue;
        for (const auto& n : names_) {
            if (base == n || lower.find(L"/" + n + L".app/") != std::wstring::npos) {
                out.push_back({ pid, path });
                break;
            }
        }
    }
    return out;
}

int AppKiller::Sweep() {
    int closed = 0;
    for (const auto& p : FindRunning()) {
        if (kill(p.pid, SIGKILL) == 0) {
            ++closed;
            Log(L"Closed %ls (pid %d)", BaseName(p.exe).c_str(), static_cast<int>(p.pid));
        } else if (errno != ESRCH && failed_.insert(p.pid).second) {
            Log(L"WARNING: could not close %ls (pid %d): %ls", p.exe.c_str(),
                static_cast<int>(p.pid), FromUtf8(strerror(errno)).c_str());
        }
    }
    return closed;
}
