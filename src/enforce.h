#pragma once
// Installs the configured blocks and keeps them in force until stopped.
// Shared by the interactive command line and session mode (session.cpp).

#include <windows.h>
#include <functional>
#include <string>

#include "config.h"

struct EnforceHooks {
    // Enter on the console stops enforcement (interactive mode only).
    bool stdinStops = true;
    // Called once every block is in place; filters = WFP filter count.
    std::function<void(size_t filters)> onActive;
    // Called about once a second while active; return false to stop.
    std::function<bool()> onTick;
};

// Why Enforce returned after running.
enum class StopCause {
    Hook,     // onTick returned false
    Console,  // Ctrl+C, Ctrl+Break, closing the window, logoff, shutdown
    Stdin,    // Enter pressed
};

// Requires Administrator. Returns true after a normal stop (cause says why),
// false if the blocks could not be installed (error says why; nothing is left
// in force). Every block is lifted before it returns.
bool Enforce(const Config& cfg, const EnforceHooks& hooks, StopCause& cause, std::wstring& error);

// Installs the console handler. Call once, early.
void InstallConsoleHandler();

// Closing the console window gives the process ~5 s before Windows kills it.
// The handler waits for this signal, so call it once all cleanup and final
// reporting are done.
void ShutdownComplete();

bool IsElevated();
