#pragma once
// Closes listed applications whenever they are running.

#include <windows.h>
#include <set>
#include <string>
#include <vector>

struct RunningProcess {
    DWORD pid;
    std::wstring exe;
};

class AppKiller {
public:
    // names: exe file names (e.g. "discord.exe"), matched case-insensitively.
    // Critical Windows processes are refused with a warning.
    explicit AppKiller(const std::vector<std::wstring>& names);

    bool Empty() const { return names_.empty(); }
    const std::vector<std::wstring>& Names() const { return names_; }
    std::vector<RunningProcess> FindRunning() const;
    int Sweep();  // terminates every match; returns how many were closed

private:
    std::vector<std::wstring> names_;
    std::set<DWORD> failed_;  // pids we already warned about
    DWORD self_;
};
