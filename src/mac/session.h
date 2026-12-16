#pragma once
// macOS session mode: CheatBlock started from an exam page.
//
// The page downloads cheatblock_<token>.pkg. When the student opens it, the
// macOS installer asks for an admin password, installs the binary to
// /Library/Application Support/CheatBlock and runs the postinstall script
// (packaging/macos/scripts/postinstall). The script reads the token from the
// .pkg file name and starts the binary as a root launchd job:
//
//   cheatblock --session <token> --pkg <path of the downloaded .pkg>
//
// The binary then works like the Windows agent: reports "launched", fetches
// the session config, reports "active", sends a heartbeat every 5 s and stops
// when the server says so. On the way out it lifts every block and removes
// itself: the installed binary, the launchd job, the installer receipt and the
// downloaded .pkg.
//
// A cancelled password prompt never runs anything, so it cannot be reported:
// the server times the session out as "not_launched". Quitting the job
// (Activity Monitor "Quit", launchctl) is reported as "closed_by_user"; a
// Force Quit (SIGKILL) shows up as missing heartbeats.

#include <string>

struct SessionArgs {
    std::string token;
    std::string server;   // e.g. https://exam.example.com (no trailing slash)
    std::string pkgPath;  // downloaded .pkg, deleted when the session ends
};

int RunSession(const SessionArgs& args);

// Server the binary reports to unless --server is given. Set at build time:
//   sh build.sh https://exam.example.com
std::string DefaultServerUrl();
