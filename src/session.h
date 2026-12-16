#pragma once
// Session mode: CheatBlock started from an exam page.
//
// The page downloads the exe as "cheatblock_<token>.exe". When the student
// opens it:
//   1. launcher (not elevated): reports "launched", then relaunches itself
//      with the UAC prompt. A declined prompt is reported as
//      "elevation_denied" and the exe deletes itself.
//   2. elevated child: downloads the session's config, installs the blocks,
//      reports "active" and sends a heartbeat every 5 s. The server answers
//      "continue" or "stop".
//   3. on "stop" it lifts every block, reports "stopped" and deletes itself.
//      Closing the window or Ctrl+C reports "closed_by_user" first.
// Being killed (Task Manager) cannot be reported by the exe itself; the server
// notices the missing heartbeats instead.

#include <string>

struct SessionArgs {
    std::wstring token;
    std::wstring server;   // e.g. https://exam.example.com (no trailing slash)
    std::wstring exePath;  // this exe, deleted when the session ends
    bool elevated = false; // true in the relaunched (elevated) child
};

int RunSession(const SessionArgs& args);

// "cheatblock_<token>.exe", also with a browser's " (1)" suffix.
bool TokenFromExeName(const std::wstring& exePath, std::wstring& token);

// Server the exe reports to unless --server is given. Set at build time:
//   build.bat https://exam.example.com
std::wstring DefaultServerUrl();
