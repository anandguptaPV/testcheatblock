#pragma once
// Network filtering via the Windows Filtering Platform.
//
// All filters live in a WFP *dynamic session*: they are owned by this process
// and Windows removes them automatically when it exits, crashes or is killed.
// Nothing permanent is changed on the machine.

#include <winsock2.h>
#include <windows.h>
#include <fwpmu.h>
#include <set>
#include <string>
#include <vector>

#include "config.h"

struct Address {
    bool v6 = false;
    UINT32 v4 = 0;       // host byte order (what WFP expects)
    UINT8 v6b[16] = {};
};

// DNS lookup (requires WSAStartup). Returns both IPv4 and IPv6 results.
std::vector<Address> Resolve(const std::wstring& host);
std::wstring ToString(const Address& addr);

class NetBlocker {
public:
    ~NetBlocker() { Close(); }

    DWORD Open();   // engine + dynamic session + our sublayer
    void Close();   // ends the session -> every filter is removed

    // Base rules, added in one transaction:
    //  allowlist: block all outbound, permit DNS / DHCP / loopback / [allow_ports]
    //  every mode: cut each app in [block_apps_network] off the network
    DWORD Install(const Config& cfg);

    // Resolves hosts (plus their "www." variant) and adds a permit (allowlist)
    // or block (blocklist) filter for every address not seen before. Safe to
    // call repeatedly to pick up rotating CDN addresses. Returns the number of
    // new addresses, or -1 on a WFP error.
    int SyncHosts(const std::vector<std::wstring>& hosts, bool permit);

    size_t FilterCount() const { return filters_; }

private:
    DWORD AddFilter(const GUID& layer, const std::wstring& name, FWP_ACTION_TYPE action,
                    UINT8 weight, FWPM_FILTER_CONDITION0* conds, UINT32 count);
    DWORD AddPortRule(const PortRule& rule);
    DWORD AddRange(const IpRange& range);
    bool CoveredByRange(const Address& a) const;
    DWORD AddAppFilter(const std::wstring& path, FWP_ACTION_TYPE action, UINT8 weight,
                       const GUID* const* layers, size_t layerCount);
    DWORD AddAddressFilter(const Address& addr, const std::wstring& host, bool permit);

    HANDLE engine_ = nullptr;
    size_t filters_ = 0;
    std::set<std::string> known_;          // addresses already filtered
    std::set<std::wstring> unresolved_;    // hosts already warned about
    std::vector<IpRange> ranges_;          // [allow_ranges], to skip covered addresses
};
