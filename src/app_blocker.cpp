#include "app_blocker.h"

#include <tlhelp32.h>

#include "log.h"

namespace {

// Killing any of these would crash or log out the session.
const wchar_t* const kProtected[] = {
    L"system", L"smss.exe", L"csrss.exe", L"wininit.exe", L"winlogon.exe",
    L"services.exe", L"lsass.exe", L"svchost.exe", L"explorer.exe",
    L"dwm.exe", L"conhost.exe", L"fontdrvhost.exe",
};

bool IsProtected(const std::wstring& name) {
    for (const wchar_t* p : kProtected)
        if (_wcsicmp(name.c_str(), p) == 0) return true;
    return false;
}

}  // namespace

AppKiller::AppKiller(const std::vector<std::wstring>& names) : self_(GetCurrentProcessId()) {
    for (const auto& n : names) {
        if (IsProtected(n)) Log(L"WARNING: refusing to close system process %ls", n.c_str());
        else names_.push_back(n);
    }
}

std::vector<RunningProcess> AppKiller::FindRunning() const {
    std::vector<RunningProcess> out;
    if (names_.empty()) return out;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;

    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    for (BOOL more = Process32FirstW(snap, &pe); more; more = Process32NextW(snap, &pe)) {
        if (pe.th32ProcessID == self_) continue;
        for (const auto& n : names_) {
            if (_wcsicmp(pe.szExeFile, n.c_str()) == 0) {
                out.push_back({ pe.th32ProcessID, pe.szExeFile });
                break;
            }
        }
    }
    CloseHandle(snap);
    return out;
}

int AppKiller::Sweep() {
    int closed = 0;
    for (const auto& p : FindRunning()) {
        HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, p.pid);
        if (h && TerminateProcess(h, 1)) {
            ++closed;
            Log(L"Closed %ls (pid %lu)", p.exe.c_str(), p.pid);
        } else if (failed_.insert(p.pid).second) {
            Log(L"WARNING: could not close %ls (pid %lu), error %lu",
                p.exe.c_str(), p.pid, GetLastError());
        }
        if (h) CloseHandle(h);
    }
    return closed;
}
