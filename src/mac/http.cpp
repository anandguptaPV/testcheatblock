#include "http.h"

#include <curl/curl.h>

namespace {

size_t OnData(char* data, size_t size, size_t count, void* user) {
    auto* body = static_cast<std::string*>(user);
    size_t n = size * count;
    if (body->size() + n > 1024 * 1024) return 0;  // a config is a few KB; abort anything huge
    body->append(data, n);
    return n;
}

}  // namespace

void HttpInit() { curl_global_init(CURL_GLOBAL_DEFAULT); }

HttpResult HttpRequest(const std::string& url, const FormFields& form, long timeoutMs) {
    HttpResult res;
    CURL* curl = curl_easy_init();
    if (!curl) {
        res.error = "curl_easy_init failed";
        return res;
    }

    std::string body;
    for (const auto& f : form) {
        char* k = curl_easy_escape(curl, f.first.c_str(), static_cast<int>(f.first.size()));
        char* v = curl_easy_escape(curl, f.second.c_str(), static_cast<int>(f.second.size()));
        if (!body.empty()) body += '&';
        body += std::string(k ? k : "") + '=' + (v ? v : "");
        curl_free(k);
        curl_free(v);
    }

    curl_slist* headers = curl_slist_append(nullptr, "Accept: text/plain");
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "CheatBlock/1.0");
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, timeoutMs);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, timeoutMs);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, OnData);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &res.body);
    if (!form.empty()) {
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
    }

    CURLcode rc = curl_easy_perform(curl);
    if (rc == CURLE_OK) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &res.status);
    } else {
        res.error = curl_easy_strerror(rc);
    }
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return res;
}
