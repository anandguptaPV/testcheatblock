#pragma once
// macOS: installs the configured blocks and keeps them in force until stopped.
// Shared by the interactive command line and session mode (session.cpp).

#include <functional>
#include <string>

#include "../config.h"

struct EnforceHooks {
    // Enter on the terminal stops enforcement (interactive mode only).
    bool stdinStops = true;
    // Called once every block is in place.
    std::function<void(size_t rules, size_t addresses)> onActive;
    // Called about once a second while active; return false to stop.
    std::function<bool()> onTick;
};

enum class StopCause {
    Hook,    // onTick returned false
    Signal,  // SIGINT, SIGTERM (Activity Monitor "Quit", launchctl), SIGHUP, SIGQUIT
    Stdin,   // Enter pressed
};

// Call once, early: routes SIGINT/SIGTERM/SIGHUP/SIGQUIT to a clean stop.
void InstallSignalHandlers();

// Requires root. Returns true after a normal stop (cause says why), false if
// the blocks could not be installed (error says why; nothing is left in force).
// Every block is lifted before it returns.
bool Enforce(const Config& cfg, const EnforceHooks& hooks, StopCause& cause, std::wstring& error);
