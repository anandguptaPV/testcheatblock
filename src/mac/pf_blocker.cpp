#include "pf_blocker.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <signal.h>
#include <string.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <algorithm>

#include "../log.h"

namespace {

const char kPfctl[] = "/sbin/pfctl";
const char kAnchor[] = "com.apple/cheatblock";
const char kHostTable[] = "cb_hosts";

// Runs a program with `input` on stdin; stdout and stderr go to *output.
// Returns the exit code, or -1 if it could not be run.
int Run(const std::vector<std::string>& args, const std::string& input = "",
        std::string* output = nullptr) {
    std::vector<char*> argv;
    for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);

    int in[2], out[2];
    if (pipe(in) != 0) return -1;
    if (pipe(out) != 0) { close(in[0]); close(in[1]); return -1; }

    pid_t pid = fork();
    if (pid < 0) {
        close(in[0]); close(in[1]); close(out[0]); close(out[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(in[0], STDIN_FILENO);
        dup2(out[1], STDOUT_FILENO);
        dup2(out[1], STDERR_FILENO);
        close(in[0]); close(in[1]); close(out[0]); close(out[1]);
        execv(argv[0], argv.data());
        _exit(127);
    }
    close(in[0]);
    close(out[1]);

    // pfctl reads all of its input before writing anything, and our rulesets
    // are a few KB, so writing everything first cannot deadlock.
    size_t off = 0;
    while (off < input.size()) {
        ssize_t n = write(in[1], input.data() + off, input.size() - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        off += static_cast<size_t>(n);
    }
    close(in[1]);

    std::string text;
    char buf[4096];
    for (;;) {
        ssize_t n = read(out[0], buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        text.append(buf, static_cast<size_t>(n));
    }
    close(out[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (output) *output = text;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

int Pfctl(std::vector<std::string> args, const std::string& input = "",
          std::string* output = nullptr) {
    args.insert(args.begin(), kPfctl);
    return Run(args, input, output);
}

// pfctl output minus the ALTQ notices it prints on every call.
std::wstring Clean(const std::string& text) {
    std::string out;
    size_t start = 0;
    while (start < text.size()) {
        size_t nl = text.find('\n', start);
        if (nl == std::string::npos) nl = text.size();
        std::string line = text.substr(start, nl - start);
        start = nl + 1;
        if (line.empty() || line.find("ALTQ") != std::string::npos) continue;
        if (!out.empty()) out += "; ";
        out += line;
    }
    return FromUtf8(out);
}

bool FlushAnchor(std::string* output = nullptr) {
    std::string a, b;
    int r1 = Pfctl({ "-a", kAnchor, "-F", "rules" }, "", &a);
    int r2 = Pfctl({ "-a", kAnchor, "-F", "Tables" }, "", &b);
    if (output) *output = a + b;
    return r1 == 0 && r2 == 0;
}

std::string Key(const Address& a) {
    return std::string(1, a.v6 ? '6' : '4') +
           std::string(reinterpret_cast<const char*>(a.b), a.v6 ? 16 : 4);
}

bool IsIpLiteral(const std::wstring& host) {
    uint8_t buf[16];
    std::string h = ToUtf8(host);
    return inet_pton(AF_INET, h.c_str(), buf) == 1 || inet_pton(AF_INET6, h.c_str(), buf) == 1;
}

// Only bare domains ("canvasjs.com") get a "www." twin.
bool WantsWwwVariant(const std::wstring& host) {
    return !IsIpLiteral(host) && std::count(host.begin(), host.end(), L'.') == 1;
}

bool InRange(const Address& a, const IpRange& r) {
    if (a.v6 != r.v6) return false;
    int full = r.prefix / 8, rem = r.prefix % 8;
    if (memcmp(a.b, r.addr, full) != 0) return false;
    if (rem == 0) return true;
    uint8_t m = static_cast<uint8_t>(0xFF << (8 - rem));
    return (a.b[full] & m) == (r.addr[full] & m);
}

std::string PortSpec(const PortRule& r) {
    return r.portLow == r.portHigh ? std::to_string(r.portLow)
                                   : std::to_string(r.portLow) + ":" + std::to_string(r.portHigh);
}

}  // namespace

std::vector<Address> Resolve(const std::wstring& host) {
    std::vector<Address> out;
    addrinfo hints = {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;  // one entry per address, not per socket type
    addrinfo* res = nullptr;
    if (getaddrinfo(ToUtf8(host).c_str(), nullptr, &hints, &res) != 0) return out;
    for (addrinfo* p = res; p; p = p->ai_next) {
        Address a;
        if (p->ai_family == AF_INET) {
            memcpy(a.b, &reinterpret_cast<sockaddr_in*>(p->ai_addr)->sin_addr, 4);
        } else if (p->ai_family == AF_INET6) {
            a.v6 = true;
            memcpy(a.b, &reinterpret_cast<sockaddr_in6*>(p->ai_addr)->sin6_addr, 16);
        } else {
            continue;
        }
        out.push_back(a);
    }
    freeaddrinfo(res);
    return out;
}

std::wstring ToString(const Address& a) {
    char buf[INET6_ADDRSTRLEN] = {};
    inet_ntop(a.v6 ? AF_INET6 : AF_INET, a.b, buf, sizeof(buf));
    return FromUtf8(buf);
}

bool PfBlocker::Cleanup(std::wstring& output) {
    std::string out;
    bool ok = FlushAnchor(&out);
    output = Clean(out);
    return ok;
}

bool PfBlocker::Open(std::wstring& error) {
    std::string out;
    if (access(kPfctl, X_OK) != 0) {
        error = L"/sbin/pfctl not found";
        return false;
    }

    // The anchor only takes effect if the main ruleset evaluates "com.apple/*".
    // Stock macOS loads /etc/pf.conf (which does) at boot; if nothing is loaded
    // at all, load it now - that is exactly what the boot job does.
    auto hooked = [&]() {
        Pfctl({ "-s", "rules" }, "", &out);
        return out.find("anchor \"com.apple/*\"") != std::string::npos;
    };
    if (!hooked()) {
        if (Clean(out).empty()) Pfctl({ "-f", "/etc/pf.conf" }, "", &out);
        if (!hooked()) {
            error = L"the loaded pf ruleset has no 'anchor \"com.apple/*\"' line, so CheatBlock's "
                    L"rules would never be evaluated. Restore the stock /etc/pf.conf, or add "
                    L"that line to it, then run: sudo pfctl -f /etc/pf.conf";
            return false;
        }
    }

    FlushAnchor();  // rules left behind by a previous run that was hard-killed

    if (Pfctl({ "-E" }, "", &out) != 0) {
        error = L"pfctl -E failed: " + Clean(out);
        return false;
    }
    size_t t = out.find("Token : ");
    if (t != std::string::npos) {
        t += 8;
        size_t e = out.find_first_not_of("0123456789", t);
        token_ = out.substr(t, e == std::string::npos ? std::string::npos : e - t);
    }
    open_ = true;
    StartWatchdog();
    return true;
}

// Forks a process that waits for CheatBlock to exit and then empties the
// anchor. A clean shutdown stops it first (see Close) so it never races a
// later CheatBlock run.
void PfBlocker::StartWatchdog() {
    pid_t parent = getpid();
    pid_t pid = fork();
    if (pid != 0) {
        if (pid > 0) watchdog_ = pid;
        else Log(L"WARNING: could not start the cleanup watchdog (errno %d)", errno);
        return;
    }

    // Child: leave the terminal's session so Ctrl+C / closing it don't reach us.
    setsid();
    signal(SIGINT, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    signal(SIGQUIT, SIG_IGN);
    signal(SIGTERM, SIG_DFL);
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
        dup2(devnull, STDIN_FILENO);
        dup2(devnull, STDOUT_FILENO);
        dup2(devnull, STDERR_FILENO);
        if (devnull > STDERR_FILENO) close(devnull);
    }

    bool waited = false;
    int kq = kqueue();
    if (kq >= 0) {
        struct kevent ev;
        EV_SET(&ev, parent, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, nullptr);
        if (kevent(kq, &ev, 1, nullptr, 0, nullptr) == 0) {
            struct kevent got;
            while (kevent(kq, nullptr, 0, &got, 1, nullptr) < 0 && errno == EINTR) {}
            waited = true;
        } else if (errno == ESRCH) {
            waited = true;  // parent already gone
        }
    }
    if (!waited) {
        while (getppid() == parent) sleep(1);  // reparented to launchd once it exits
    }

    FlushAnchor();
    if (!token_.empty()) Pfctl({ "-X", token_ });
    _exit(0);
}

void PfBlocker::Close() {
    if (watchdog_ > 0) {
        kill(watchdog_, SIGKILL);
        while (waitpid(watchdog_, nullptr, 0) < 0 && errno == EINTR) {}
        watchdog_ = -1;
    }
    if (open_) {
        std::string out;
        if (!FlushAnchor(&out)) Log(L"WARNING: emptying the pf anchor failed: %ls", Clean(out).c_str());
        if (!token_.empty()) Pfctl({ "-X", token_ });  // pf turns off if we were its only user
        open_ = false;
    }
}

bool PfBlocker::CoveredByRange(const Address& a) const {
    for (const auto& r : ranges_)
        if (InRange(a, r)) return true;
    return false;
}

bool PfBlocker::Install(const Config& cfg, std::wstring& error) {
    // Rules use "quick": the first match decides, so passes come before the
    // catch-all block. Only outbound traffic is filtered; replies to allowed
    // connections come back through pf's state table.
    std::string rs = "table <" + std::string(kHostTable) + "> persist\n";
    rules_ = 0;
    auto rule = [&](const std::string& r) { rs += r + "\n"; ++rules_; };

    if (cfg.webMode == WebMode::Allowlist) {
        ranges_ = cfg.allowRanges;
        if (!cfg.allowRanges.empty()) {
            rs += "table <cb_ranges> persist {";
            for (size_t i = 0; i < cfg.allowRanges.size(); ++i)
                rs += (i ? ", " : " ") + ToUtf8(cfg.allowRanges[i].text);
            rs += " }\n";
        }
        rule("pass out quick on lo0 all");
        rule("pass out quick inet6 proto icmp6 all");  // neighbor discovery, router adverts
        rule("pass out quick proto { tcp udp } to any port 53");
        rule("pass out quick inet proto udp to any port 67");   // DHCP
        rule("pass out quick inet6 proto udp to any port 547"); // DHCPv6
        for (const auto& p : cfg.allowPorts) {
            if (!p.appPath.empty())
                Log(L"WARNING: %ls %u-%u is opened for ALL apps on macOS (pf cannot filter "
                    L"by app; wanted only %ls)", p.protocol == 6 ? L"tcp" : L"udp",
                    p.portLow, p.portHigh, p.appPath.c_str());
            rule(std::string("pass out quick proto ") + (p.protocol == 6 ? "tcp" : "udp") +
                 " to any port " + PortSpec(p));
        }
        if (!cfg.allowRanges.empty()) rule("pass out quick to <cb_ranges>");
        rule("pass out quick to <" + std::string(kHostTable) + ">");
        rule("block return out quick all");
        for (const auto& path : cfg.allowAppPaths)
            Log(L"WARNING: [allow_apps] is not supported on macOS - %ls stays filtered",
                path.c_str());
    } else if (cfg.webMode == WebMode::Blocklist) {
        rule("block return out quick to <" + std::string(kHostTable) + ">");
    }

    for (const auto& path : cfg.blockAppPaths)
        Log(L"WARNING: [block_apps_network] is not supported on macOS - %ls keeps its network "
            L"access (list it in [kill_apps] to close it instead)", path.c_str());

    std::string out;
    if (Pfctl({ "-a", kAnchor, "-f", "-" }, rs, &out) != 0) {
        error = L"pfctl rejected the ruleset: " + Clean(out);
        return false;
    }
    return true;
}

int PfBlocker::SyncHosts(const std::vector<std::wstring>& hosts, bool permit) {
    struct Pending { std::wstring host; Address addr; std::string key; };
    std::vector<Pending> pending;
    std::set<std::string> seen;

    for (const auto& host : hosts) {
        std::vector<std::wstring> names{ host };
        if (WantsWwwVariant(host)) names.push_back(L"www." + host);

        bool any = false;
        for (const auto& name : names) {
            for (const Address& a : Resolve(name)) {
                any = true;
                std::string k = Key(a);
                if (known_.count(k) || !seen.insert(k).second) continue;
                if (permit && CoveredByRange(a)) continue;  // already allowed
                pending.push_back({ name, a, k });
            }
        }
        if (!any && unresolved_.insert(host).second)
            Log(L"WARNING: could not resolve %ls", host.c_str());
    }
    if (pending.empty()) return 0;

    // Add in chunks to keep each pfctl command line short.
    const size_t kChunk = 100;
    for (size_t i = 0; i < pending.size(); i += kChunk) {
        std::vector<std::string> args = { "-a", kAnchor, "-t", kHostTable, "-T", "add" };
        for (size_t j = i; j < pending.size() && j < i + kChunk; ++j)
            args.push_back(ToUtf8(ToString(pending[j].addr)));
        std::string out;
        if (Pfctl(args, "", &out) != 0) {
            Log(L"ERROR: adding host addresses to pf failed: %ls", Clean(out).c_str());
            return -1;
        }
    }

    for (const auto& p : pending) {
        known_.insert(p.key);
        Log(L"  %ls %-36ls %ls", permit ? L"allow" : L"block", p.host.c_str(),
            ToString(p.addr).c_str());
    }
    return static_cast<int>(pending.size());
}
