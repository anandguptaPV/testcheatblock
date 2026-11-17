#pragma once
// Closes listed applications whenever they are running (macOS).

#include <sys/types.h>
#include <set>
#include <string>
#include <vector>

struct RunningProcess {
    pid_t pid;
    std::wstring exe;  // full executable path
};

class AppKiller {
public:
    // names: lowercase app names without extension (config.cpp strips ".exe"
    // and ".app"). A name matches a process whose executable file has that
    // name ("discord" -> .../Discord) or that runs from inside an app bundle of
    // that name (.../Discord.app/..., which also catches its helper processes).
    // Critical macOS processes are refused with a warning.
    explicit AppKiller(const std::vector<std::wstring>& names);

    bool Empty() const { return names_.empty(); }
    const std::vector<std::wstring>& Names() const { return names_; }
    std::vector<RunningProcess> FindRunning() const;
    int Sweep();  // kills every match; returns how many were closed

private:
    std::vector<std::wstring> names_;
    std::set<pid_t> failed_;  // pids we already warned about
    pid_t self_;
};
