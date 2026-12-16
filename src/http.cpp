#include "http.h"

#include <winhttp.h>

#pragma comment(lib, "winhttp.lib")

namespace {

std::string UrlEncode(const std::string& s) {
    static const char hex[] = "0123456789ABCDEF";
    std::string out;
    for (unsigned char c : s) {
        bool plain = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                     c == '-' || c == '_' || c == '.' || c == '~';
        if (plain) {
            out += static_cast<char>(c);
        } else {
            out += '%';
            out += hex[c >> 4];
            out += hex[c & 15];
        }
    }
    return out;
}

// Closes a WinHTTP handle on scope exit.
struct Handle {
    HINTERNET h = nullptr;
    ~Handle() { if (h) WinHttpCloseHandle(h); }
};

}  // namespace

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string WideToUtf8(const std::wstring& s) {
    if (s.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0,
                                nullptr, nullptr);
    std::string out(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n,
                        nullptr, nullptr);
    return out;
}

HttpResult HttpRequest(const std::wstring& url, const FormFields& form, DWORD timeoutMs) {
    HttpResult res;

    URL_COMPONENTS uc = {};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {}, path[2048] = {}, extra[2048] = {};
    uc.lpszHostName = host;
    uc.dwHostNameLength = ARRAYSIZE(host);
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = ARRAYSIZE(path);
    uc.lpszExtraInfo = extra;
    uc.dwExtraInfoLength = ARRAYSIZE(extra);
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) {
        res.error = GetLastError();
        return res;
    }
    std::wstring object = std::wstring(path) + extra;
    if (object.empty()) object = L"/";

    std::string body;
    for (const auto& f : form) {
        if (!body.empty()) body += '&';
        body += UrlEncode(f.first) + '=' + UrlEncode(WideToUtf8(f.second));
    }
    bool post = !form.empty();

    Handle session, connect, request;
    session.h = WinHttpOpen(L"CheatBlock/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                            WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session.h)  // WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY needs Windows 8.1+
        session.h = WinHttpOpen(L"CheatBlock/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session.h) { res.error = GetLastError(); return res; }
    int t = static_cast<int>(timeoutMs);
    WinHttpSetTimeouts(session.h, t, t, t, t);

    connect.h = WinHttpConnect(session.h, host, uc.nPort, 0);
    if (!connect.h) { res.error = GetLastError(); return res; }

    DWORD flags = uc.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0;
    request.h = WinHttpOpenRequest(connect.h, post ? L"POST" : L"GET", object.c_str(), nullptr,
                                   WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!request.h) { res.error = GetLastError(); return res; }

    const wchar_t* headers = post
        ? L"Content-Type: application/x-www-form-urlencoded\r\nAccept: text/plain\r\n"
        : L"Accept: text/plain\r\n";
    if (!WinHttpSendRequest(request.h, headers, static_cast<DWORD>(-1L),
                            post ? body.data() : WINHTTP_NO_REQUEST_DATA,
                            static_cast<DWORD>(body.size()), static_cast<DWORD>(body.size()), 0) ||
        !WinHttpReceiveResponse(request.h, nullptr)) {
        res.error = GetLastError();
        return res;
    }

    DWORD status = 0, size = sizeof(status);
    WinHttpQueryHeaders(request.h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX);

    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(request.h, &avail) || avail == 0) break;
        std::string chunk(avail, '\0');
        DWORD read = 0;
        if (!WinHttpReadData(request.h, chunk.data(), avail, &read) || read == 0) break;
        res.body.append(chunk.data(), read);
        if (res.body.size() > 1024 * 1024) break;  // a config is a few KB
    }
    res.status = status;
    return res;
}
