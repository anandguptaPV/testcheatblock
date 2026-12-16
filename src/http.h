#pragma once
// Minimal HTTP(S) client over WinHTTP, for talking to the session server.

#include <windows.h>
#include <string>
#include <utility>
#include <vector>

struct HttpResult {
    DWORD status = 0;    // HTTP status; 0 if no response arrived
    DWORD error = 0;     // Win32/WinHTTP error when status == 0
    std::string body;    // raw response body (UTF-8)
    bool Ok() const { return status >= 200 && status < 300; }
};

using FormFields = std::vector<std::pair<std::string, std::wstring>>;

// GET when form is empty, POST (application/x-www-form-urlencoded) otherwise.
HttpResult HttpRequest(const std::wstring& url, const FormFields& form, DWORD timeoutMs);

std::wstring Utf8ToWide(const std::string& s);
std::string WideToUtf8(const std::wstring& s);
