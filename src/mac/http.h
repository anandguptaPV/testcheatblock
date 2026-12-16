#pragma once
// Minimal HTTP(S) client over the libcurl that ships with macOS.

#include <string>
#include <utility>
#include <vector>

struct HttpResult {
    long status = 0;     // HTTP status; 0 if no response arrived
    std::string error;   // curl's message when status == 0
    std::string body;
    bool Ok() const { return status >= 200 && status < 300; }
};

using FormFields = std::vector<std::pair<std::string, std::string>>;

// Call once at startup.
void HttpInit();

// GET when form is empty, POST (application/x-www-form-urlencoded) otherwise.
HttpResult HttpRequest(const std::string& url, const FormFields& form, long timeoutMs);
