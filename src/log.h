#pragma once
// Tiny timestamped console logger (Windows and macOS).

#include <stdarg.h>
#include <stdio.h>
#include <wchar.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

inline void Log(const wchar_t* fmt, ...) {
#ifdef _WIN32
    SYSTEMTIME st;
    GetLocalTime(&st);
    wprintf(L"[%02u:%02u:%02u] ", st.wHour, st.wMinute, st.wSecond);
#else
    time_t now = time(nullptr);
    struct tm t;
    localtime_r(&now, &t);
    wprintf(L"[%02d:%02d:%02d] ", t.tm_hour, t.tm_min, t.tm_sec);
#endif
    va_list ap;
    va_start(ap, fmt);
    vwprintf(fmt, ap);
    va_end(ap);
    wprintf(L"\n");
    fflush(stdout);
}
