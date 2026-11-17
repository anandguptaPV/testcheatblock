#pragma once
// Network filtering on macOS via pf (the BSD packet filter built into macOS).
//
// Rules are loaded into the anchor "com.apple/cheatblock". The stock
// /etc/pf.conf already evaluates every "com.apple/*" anchor, so the main
// ruleset is never edited. pf is switched on with a reference token
// (pfctl -E / -X), so another tool that also enabled pf keeps it on.
//
// pf has no equivalent of a WFP dynamic session, so CheatBlock cleans up in
// three places: on a normal exit, in signal handlers (Ctrl+C, closing the
// terminal, kill), and in a small watchdog process that empties the anchor if
// CheatBlock dies without cleaning up (kill -9, crash). If both are killed,
// run "sudo cheatblock --cleanup", or reboot (pf rules are not persistent).
//
// Limitation: pf filters by address and port, never by application, so
// [allow_apps], [block_apps_network] and the app part of [allow_ports] cannot
// be enforced on macOS. They are reported and skipped.

#include <stdint.h>
#include <sys/types.h>
#include <set>
#include <string>
#include <vector>

#include "../config.h"

struct Address {
    bool v6 = false;
    uint8_t b[16] = {};  // network byte order (first 4 bytes for IPv4)
};

std::vector<Address> Resolve(const std::wstring& host);
std::wstring ToString(const Address& addr);

class PfBlocker {
public:
    ~PfBlocker() { Close(); }

    // Checks that pf evaluates our anchor, enables pf and starts the watchdog.
    bool Open(std::wstring& error);
    // Empties the anchor, releases our pf reference and stops the watchdog.
    void Close();

    // Loads the base ruleset into the anchor:
    //  allowlist: block all outbound, pass DNS / DHCP / loopback / ICMPv6 /
    //             [allow_ports] / [allow_ranges] / resolved hosts
    //  blocklist: block outbound to resolved hosts
    bool Install(const Config& cfg, std::wstring& error);

    // Resolves hosts (plus their "www." variant) and adds every new address to
    // the anchor's host table. Returns the number of new addresses, or -1 on a
    // pfctl error.
    int SyncHosts(const std::vector<std::wstring>& hosts, bool permit);

    size_t RuleCount() const { return rules_; }
    size_t AddressCount() const { return known_.size(); }

    // Removes leftover CheatBlock rules (for --cleanup after a hard kill).
    static bool Cleanup(std::wstring& output);

private:
    void StartWatchdog();
    bool CoveredByRange(const Address& a) const;

    bool open_ = false;
    std::string token_;        // pf enable reference (pfctl -E)
    pid_t watchdog_ = -1;
    size_t rules_ = 0;
    std::set<std::string> known_;          // addresses already in the table
    std::set<std::wstring> unresolved_;    // hosts already warned about
    std::vector<IpRange> ranges_;          // [allow_ranges], to skip covered addresses
};
