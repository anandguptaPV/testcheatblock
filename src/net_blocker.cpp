#include "net_blocker.h"

#include <ws2tcpip.h>
#include <rpc.h>
#include <algorithm>

#include "log.h"

#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "rpcrt4.lib")

namespace {

// {B3A4D1F2-7C55-4E8B-9A61-3F2E0D7C9A10}
const GUID kSubLayer =
    { 0xb3a4d1f2, 0x7c55, 0x4e8b, { 0x9a, 0x61, 0x3f, 0x2e, 0x0d, 0x7c, 0x9a, 0x10 } };

// Filter weights inside our sublayer (higher wins).
enum : UINT8 {
    W_BLOCK_ALL  = 1,   // allowlist catch-all
    W_PERMIT     = 10,  // allowed hosts, DNS, DHCP, loopback
    W_BLOCK_HOST = 12,  // blocklist hosts
    W_BLOCK_APP  = 15,  // blocked apps beat every permit
};

const GUID* const kConnectLayers[] = { &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                                       &FWPM_LAYER_ALE_AUTH_CONNECT_V6 };
const GUID* const kAppLayers[] = { &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                                   &FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                                   &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                                   &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 };

// Aborts the WFP transaction unless Commit() succeeded.
class Transaction {
public:
    explicit Transaction(HANDLE engine) : engine_(engine) {}
    ~Transaction() { if (open_) FwpmTransactionAbort0(engine_); }
    DWORD Begin() {
        DWORD r = FwpmTransactionBegin0(engine_, 0);
        open_ = (r == ERROR_SUCCESS);
        return r;
    }
    DWORD Commit() {
        DWORD r = FwpmTransactionCommit0(engine_);
        if (r == ERROR_SUCCESS) open_ = false;
        return r;
    }
private:
    HANDLE engine_;
    bool open_ = false;
};

FWPM_FILTER_CONDITION0 RemotePort(UINT16 port) {
    FWPM_FILTER_CONDITION0 c = {};
    c.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.type = FWP_UINT16;
    c.conditionValue.uint16 = port;
    return c;
}

FWPM_FILTER_CONDITION0 Loopback() {
    FWPM_FILTER_CONDITION0 c = {};
    c.fieldKey = FWPM_CONDITION_FLAGS;
    c.matchType = FWP_MATCH_FLAGS_ALL_SET;
    c.conditionValue.type = FWP_UINT32;
    c.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
    return c;
}

std::string Key(const Address& a) {
    std::string k(1, a.v6 ? '6' : '4');
    if (a.v6) k.append(reinterpret_cast<const char*>(a.v6b), 16);
    else      k.append(reinterpret_cast<const char*>(&a.v4), 4);
    return k;
}

bool IsIpLiteral(const std::wstring& host) {
    UINT8 buf[16];
    return InetPtonW(AF_INET, host.c_str(), buf) == 1 ||
           InetPtonW(AF_INET6, host.c_str(), buf) == 1;
}

// Only bare domains ("canvasjs.com") get a "www." twin; for deeper names like
// "bucket.s3.amazonaws.com" it is meaningless (and S3 answers it anyway).
bool WantsWwwVariant(const std::wstring& host) {
    return !IsIpLiteral(host) && std::count(host.begin(), host.end(), L'.') == 1;
}

bool InRange(const Address& a, const IpRange& r) {
    if (a.v6 != r.v6) return false;
    if (!a.v6) {
        UINT32 net;
        memcpy(&net, r.addr, 4);
        UINT32 mask = r.prefix == 0 ? 0 : (0xFFFFFFFFu << (32 - r.prefix));
        return (a.v4 & mask) == (ntohl(net) & mask);
    }
    int full = r.prefix / 8, rem = r.prefix % 8;
    if (memcmp(a.v6b, r.addr, full) != 0) return false;
    if (rem == 0) return true;
    UINT8 m = static_cast<UINT8>(0xFF << (8 - rem));
    return (a.v6b[full] & m) == (r.addr[full] & m);
}

}  // namespace

std::vector<Address> Resolve(const std::wstring& host) {
    std::vector<Address> out;
    ADDRINFOW hints = {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;  // one entry per address, not per socket type
    ADDRINFOW* res = nullptr;
    if (GetAddrInfoW(host.c_str(), nullptr, &hints, &res) != 0) return out;
    for (ADDRINFOW* p = res; p; p = p->ai_next) {
        Address a;
        if (p->ai_family == AF_INET) {
            auto* sa = reinterpret_cast<sockaddr_in*>(p->ai_addr);
            a.v4 = ntohl(sa->sin_addr.S_un.S_addr);
        } else if (p->ai_family == AF_INET6) {
            auto* sa = reinterpret_cast<sockaddr_in6*>(p->ai_addr);
            a.v6 = true;
            memcpy(a.v6b, &sa->sin6_addr, 16);
        } else {
            continue;
        }
        out.push_back(a);
    }
    FreeAddrInfoW(res);
    return out;
}

std::wstring ToString(const Address& a) {
    wchar_t buf[INET6_ADDRSTRLEN] = {};
    if (a.v6) {
        InetNtopW(AF_INET6, a.v6b, buf, ARRAYSIZE(buf));
    } else {
        IN_ADDR in = {};
        in.S_un.S_addr = htonl(a.v4);
        InetNtopW(AF_INET, &in, buf, ARRAYSIZE(buf));
    }
    return buf;
}

DWORD NetBlocker::Open() {
    FWPM_SESSION0 session = {};
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.displayData.name = const_cast<wchar_t*>(L"CheatBlock session");

    DWORD r = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine_);
    if (r != ERROR_SUCCESS) return r;

    FWPM_SUBLAYER0 sub = {};
    sub.subLayerKey = kSubLayer;
    sub.displayData.name = const_cast<wchar_t*>(L"CheatBlock sublayer");
    sub.weight = 0xFFFF;  // evaluated first among sublayers
    r = FwpmSubLayerAdd0(engine_, &sub, nullptr);
    if (r != ERROR_SUCCESS && r != static_cast<DWORD>(FWP_E_ALREADY_EXISTS)) {
        Close();
        return r;
    }
    return ERROR_SUCCESS;
}

void NetBlocker::Close() {
    if (engine_) {
        FwpmEngineClose0(engine_);
        engine_ = nullptr;
    }
}

DWORD NetBlocker::AddFilter(const GUID& layer, const std::wstring& name, FWP_ACTION_TYPE action,
                            UINT8 weight, FWPM_FILTER_CONDITION0* conds, UINT32 count) {
    FWPM_FILTER0 f = {};
    f.layerKey = layer;
    f.subLayerKey = kSubLayer;
    f.displayData.name = const_cast<wchar_t*>(name.c_str());
    f.action.type = action;
    f.weight.type = FWP_UINT8;
    f.weight.uint8 = weight;
    f.numFilterConditions = count;
    f.filterCondition = conds;
    DWORD r = FwpmFilterAdd0(engine_, &f, nullptr, nullptr);
    if (r == ERROR_SUCCESS) ++filters_;
    return r;
}

DWORD NetBlocker::AddPortRule(const PortRule& rule) {
    FWPM_FILTER_CONDITION0 conds[3] = {};

    conds[0].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    conds[0].matchType = FWP_MATCH_EQUAL;
    conds[0].conditionValue.type = FWP_UINT8;
    conds[0].conditionValue.uint8 = rule.protocol;

    FWP_RANGE0 range = {};
    conds[1].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
    if (rule.portLow == rule.portHigh) {
        conds[1] = RemotePort(rule.portLow);
    } else {
        range.valueLow.type = FWP_UINT16;
        range.valueLow.uint16 = rule.portLow;
        range.valueHigh.type = FWP_UINT16;
        range.valueHigh.uint16 = rule.portHigh;
        conds[1].matchType = FWP_MATCH_RANGE;
        conds[1].conditionValue.type = FWP_RANGE_TYPE;
        conds[1].conditionValue.rangeValue = &range;
    }

    UINT32 count = 2;
    FWP_BYTE_BLOB* appId = nullptr;
    if (!rule.appPath.empty()) {
        DWORD r = FwpmGetAppIdFromFileName0(rule.appPath.c_str(), &appId);
        if (r != ERROR_SUCCESS) {
            Log(L"WARNING: port rule app %ls not found (0x%08X) - rule skipped",
                rule.appPath.c_str(), r);
            return ERROR_SUCCESS;
        }
        conds[2].fieldKey = FWPM_CONDITION_ALE_APP_ID;
        conds[2].matchType = FWP_MATCH_EQUAL;
        conds[2].conditionValue.type = FWP_BYTE_BLOB_TYPE;
        conds[2].conditionValue.byteBlob = appId;
        count = 3;
    }

    std::wstring name = L"CheatBlock: allow " +
                        std::wstring(rule.protocol == IPPROTO_TCP ? L"tcp " : L"udp ") +
                        std::to_wstring(rule.portLow) + L"-" + std::to_wstring(rule.portHigh);
    DWORD r = ERROR_SUCCESS;
    for (const GUID* layer : kConnectLayers) {
        r = AddFilter(*layer, name, FWP_ACTION_PERMIT, W_PERMIT, conds, count);
        if (r != ERROR_SUCCESS) break;
    }
    if (appId) FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
    return r;
}

DWORD NetBlocker::AddRange(const IpRange& range) {
    FWPM_FILTER_CONDITION0 c = {};
    c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
    c.matchType = FWP_MATCH_EQUAL;

    FWP_V4_ADDR_AND_MASK v4 = {};
    FWP_V6_ADDR_AND_MASK v6 = {};
    if (range.v6) {
        memcpy(v6.addr, range.addr, 16);
        v6.prefixLength = range.prefix;
        c.conditionValue.type = FWP_V6_ADDR_MASK;
        c.conditionValue.v6AddrMask = &v6;
    } else {
        UINT32 addr;
        memcpy(&addr, range.addr, 4);
        v4.addr = ntohl(addr);
        v4.mask = range.prefix == 0 ? 0 : (0xFFFFFFFFu << (32 - range.prefix));
        c.conditionValue.type = FWP_V4_ADDR_MASK;
        c.conditionValue.v4AddrMask = &v4;
    }
    const GUID& layer = range.v6 ? FWPM_LAYER_ALE_AUTH_CONNECT_V6 : FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    return AddFilter(layer, L"CheatBlock: allow range " + range.text, FWP_ACTION_PERMIT,
                     W_PERMIT, &c, 1);
}

bool NetBlocker::CoveredByRange(const Address& a) const {
    for (const auto& r : ranges_)
        if (InRange(a, r)) return true;
    return false;
}

// Permits or blocks all traffic of one executable. A missing exe is logged
// and skipped rather than failing the whole install.
DWORD NetBlocker::AddAppFilter(const std::wstring& path, FWP_ACTION_TYPE action, UINT8 weight,
                               const GUID* const* layers, size_t layerCount) {
    FWP_BYTE_BLOB* appId = nullptr;
    DWORD r = FwpmGetAppIdFromFileName0(path.c_str(), &appId);
    const wchar_t* verb = action == FWP_ACTION_PERMIT ? L"allow" : L"block";
    if (r != ERROR_SUCCESS) {
        Log(L"WARNING: cannot %ls app %ls (error 0x%08X) - skipped", verb, path.c_str(), r);
        return ERROR_SUCCESS;
    }
    FWPM_FILTER_CONDITION0 c = {};
    c.fieldKey = FWPM_CONDITION_ALE_APP_ID;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.type = FWP_BYTE_BLOB_TYPE;
    c.conditionValue.byteBlob = appId;

    std::wstring name = std::wstring(L"CheatBlock: ") + verb + L" app " + path;
    for (size_t i = 0; i < layerCount && r == ERROR_SUCCESS; ++i)
        r = AddFilter(*layers[i], name, action, weight, &c, 1);
    FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
    if (r == ERROR_SUCCESS)
        Log(L"Network %ls for app: %ls", action == FWP_ACTION_PERMIT ? L"ALLOWED" : L"blocked",
            path.c_str());
    return r;
}

DWORD NetBlocker::Install(const Config& cfg) {
    if (cfg.webMode == WebMode::Allowlist) ranges_ = cfg.allowRanges;
    Transaction txn(engine_);
    DWORD r = txn.Begin();
    if (r != ERROR_SUCCESS) return r;

    if (cfg.webMode == WebMode::Allowlist) {
        for (const auto& rule : cfg.allowPorts) {
            if ((r = AddPortRule(rule)) != ERROR_SUCCESS) return r;
        }
        for (const auto& range : cfg.allowRanges) {
            if ((r = AddRange(range)) != ERROR_SUCCESS) return r;
        }
        for (const auto& path : cfg.allowAppPaths) {
            if ((r = AddAppFilter(path, FWP_ACTION_PERMIT, W_PERMIT, kConnectLayers,
                                  ARRAYSIZE(kConnectLayers))) != ERROR_SUCCESS) return r;
        }
        for (const GUID* layer : kConnectLayers) {
            bool v6 = (layer == &FWPM_LAYER_ALE_AUTH_CONNECT_V6);
            FWPM_FILTER_CONDITION0 dns = RemotePort(53);
            FWPM_FILTER_CONDITION0 dhcp = RemotePort(v6 ? 547 : 67);
            FWPM_FILTER_CONDITION0 loop = Loopback();

            if ((r = AddFilter(*layer, L"CheatBlock: block all outbound", FWP_ACTION_BLOCK,
                               W_BLOCK_ALL, nullptr, 0)) != ERROR_SUCCESS ||
                (r = AddFilter(*layer, L"CheatBlock: allow DNS", FWP_ACTION_PERMIT,
                               W_PERMIT, &dns, 1)) != ERROR_SUCCESS ||
                (r = AddFilter(*layer, L"CheatBlock: allow DHCP", FWP_ACTION_PERMIT,
                               W_PERMIT, &dhcp, 1)) != ERROR_SUCCESS ||
                (r = AddFilter(*layer, L"CheatBlock: allow loopback", FWP_ACTION_PERMIT,
                               W_PERMIT, &loop, 1)) != ERROR_SUCCESS) {
                return r;
            }
        }
    }

    for (const auto& path : cfg.blockAppPaths) {
        if ((r = AddAppFilter(path, FWP_ACTION_BLOCK, W_BLOCK_APP, kAppLayers,
                              ARRAYSIZE(kAppLayers))) != ERROR_SUCCESS) return r;
    }

    return txn.Commit();
}

DWORD NetBlocker::AddAddressFilter(const Address& a, const std::wstring& host, bool permit) {
    FWP_BYTE_ARRAY16 bytes = {};
    FWPM_FILTER_CONDITION0 c = {};
    c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
    c.matchType = FWP_MATCH_EQUAL;
    if (a.v6) {
        memcpy(bytes.byteArray16, a.v6b, 16);
        c.conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
        c.conditionValue.byteArray16 = &bytes;
    } else {
        c.conditionValue.type = FWP_UINT32;
        c.conditionValue.uint32 = a.v4;
    }
    const GUID& layer = a.v6 ? FWPM_LAYER_ALE_AUTH_CONNECT_V6 : FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    std::wstring name = (permit ? L"CheatBlock: allow " : L"CheatBlock: block ") + host;
    return AddFilter(layer, name, permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK,
                     permit ? W_PERMIT : W_BLOCK_HOST, &c, 1);
}

int NetBlocker::SyncHosts(const std::vector<std::wstring>& hosts, bool permit) {
    struct Pending { std::wstring host; Address addr; std::string key; };
    std::vector<Pending> pending;
    std::set<std::string> seen;

    // Resolve outside the transaction so DNS latency doesn't hold the WFP lock.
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

    Transaction txn(engine_);
    DWORD r = txn.Begin();
    for (size_t i = 0; r == ERROR_SUCCESS && i < pending.size(); ++i)
        r = AddAddressFilter(pending[i].addr, pending[i].host, permit);
    if (r == ERROR_SUCCESS) r = txn.Commit();
    if (r != ERROR_SUCCESS) {
        Log(L"ERROR: adding host filters failed (0x%08X)", r);
        return -1;
    }

    for (const auto& p : pending) {
        known_.insert(p.key);
        Log(L"  %ls %-36ls %ls", permit ? L"allow" : L"block", p.host.c_str(),
            ToString(p.addr).c_str());
    }
    return static_cast<int>(pending.size());
}
