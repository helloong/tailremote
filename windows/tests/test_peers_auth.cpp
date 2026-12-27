#include <winsock2.h>
#include <ws2tcpip.h>
#include "AccessPassword.h"
#include "HostInternal.h"
#include "SettingsStore.h"
#include <atomic>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

using namespace tv;
using namespace tv::host_detail;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "FAIL: %s (%s:%d)\n", #cond, __FILE__, __LINE__); \
            return 1;                                                            \
        }                                                                        \
    } while (0)

namespace {

struct HttpReply {
    int status = 0;
    std::string headers;
    std::string body;
};

HttpReply rawRequest(int port, const std::string& method, const std::string& path,
                     const std::string& hostHeader,
                     const std::vector<std::pair<std::string, std::string>>& extraHeaders = {},
                     const std::string& body = {}) {
    HttpReply out;
    SOCKET fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd == INVALID_SOCKET) return out;

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        closesocket(fd);
        return out;
    }

    std::string req = method + " " + path + " HTTP/1.1\r\n"
                      "Host: " + hostHeader + "\r\n"
                      "Connection: close\r\n";
    for (const auto& [k, v] : extraHeaders) {
        req += k + ": " + v + "\r\n";
    }
    if (!body.empty()) {
        req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    }
    req += "\r\n" + body;

    size_t sent = 0;
    while (sent < req.size()) {
        int n = send(fd, req.data() + sent, static_cast<int>(req.size() - sent), 0);
        if (n <= 0) break;
        sent += static_cast<size_t>(n);
    }

    std::string raw;
    char buf[4096];
    for (;;) {
        int n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        raw.append(buf, static_cast<size_t>(n));
    }
    closesocket(fd);

    const size_t sep = raw.find("\r\n\r\n");
    if (sep == std::string::npos) return out;
    out.headers = raw.substr(0, sep);
    out.body = raw.substr(sep + 4);
    const size_t sp1 = out.headers.find(' ');
    if (sp1 != std::string::npos) {
        out.status = std::atoi(out.headers.c_str() + sp1 + 1);
    }
    return out;
}

struct SlowPeer {
    SOCKET listener = INVALID_SOCKET;
    std::atomic<int> probes{0};
    std::thread worker;
    bool start() {
        listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        BOOL reuse = TRUE;
        setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(7443);
        inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
        if (bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 ||
            listen(listener, 16) != 0) return false;
        worker = std::thread([this] {
            for (;;) {
                SOCKET fd = accept(listener, nullptr, nullptr);
                if (fd == INVALID_SOCKET) break;
                ++probes;
                char hello[8192];
                recv(fd, hello, sizeof(hello), 0);
                Sleep(300);
                const char alert[] = {21, 3, 3, 0, 2, 2, 40};
                send(fd, alert, sizeof(alert), 0);
                shutdown(fd, SD_SEND);
                closesocket(fd);
            }
        });
        return true;
    }
    ~SlowPeer() {
        closesocket(listener);
        if (worker.joinable()) worker.join();
    }
};

int testPasswordRecord() {
    CHECK(!access::isValidPassword("12345"));
    CHECK(!access::isValidPassword("\xEA\xB0\x80\xEB\x82\x98")); // Two Korean letters, six bytes.
    CHECK(access::isValidPassword("123456"));
    const std::string record = access::hashPassword("correct horse");
    CHECK(!record.empty() && record.find("correct horse") == std::string::npos);
    CHECK(record != access::hashPassword("correct horse"));
    CHECK(access::passwordMatches("correct horse", record));
    CHECK(!access::passwordMatches("Correct horse", record));
    CHECK(!access::passwordMatches("", record));
    CHECK(!access::passwordMatches("", "unreadable"));
    CHECK(!access::passwordMatches("correct horse", record.substr(0, record.size() - 1)));

    wchar_t temp[MAX_PATH]{};
    CHECK(GetTempPathW(MAX_PATH, temp) > 0);
    const std::wstring path = std::wstring(temp) + L"tailremote-access-" + std::to_wstring(GetCurrentProcessId());
    CHECK(settings::readAccessPassword(path).empty());
    CHECK(settings::writeAccessPassword(record, path));
    CHECK(settings::readAccessPassword(path) == record);
    HANDLE held = CreateFileW(path.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    CHECK(held != INVALID_HANDLE_VALUE);
    const std::string locked = settings::readAccessPassword(path);
    CloseHandle(held);
    CHECK(!locked.empty() && !access::passwordMatches("correct horse", locked)); // Unreadable stays closed.
    CHECK(settings::writeAccessPassword({}, path));
    CHECK(settings::readAccessPassword(path).empty());
    CHECK(settings::writeAccessPassword({}, path));
    return 0;
}

std::string cookieFrom(const HttpReply& reply, const std::string& name) {
    const size_t at = reply.headers.find("Set-Cookie: " + name + "=");
    if (at == std::string::npos) return {};
    const size_t start = at + std::strlen("Set-Cookie: ");
    return reply.headers.substr(start, reply.headers.find_first_of(";\r", start) - start);
}

int testPasswordGate(HostState& state, int mainPort, int directPort) {
    using Headers = std::vector<std::pair<std::string, std::string>>;
    const std::string tailnetHost = "win.ts.net:7443", directHost = "127.0.0.1:" + std::to_string(directPort);
    const std::string codeCookie = "tr_direct=" + state.directCfg.token;
    auto tailnet = [&](const std::string& method, const std::string& path, const std::string& cookie = {},
                       const std::string& body = {}) {
        Headers headers{{"X-Forwarded-For", "100.64.0.99"}, {"Origin", "https://" + tailnetHost},
                        {"Content-Type", "application/json"}};
        if (!cookie.empty()) headers.push_back({"Cookie", cookie});
        return rawRequest(mainPort, method, path, tailnetHost, headers, body);
    };
    auto direct = [&](const std::string& method, const std::string& path, const std::string& cookie,
                      const std::string& body = {}) {
        Headers headers{{"Origin", "http://" + directHost}, {"Content-Type", "application/json"}};
        if (!cookie.empty()) headers.push_back({"Cookie", cookie});
        return rawRequest(directPort, method, path, directHost, headers, body);
    };
    auto setPassword = [&](const std::string& record) {
        std::lock_guard lock(state.mutex);
        state.accessPassword = record;
        state.accessGrants.clear();
        state.passwordFailures.clear();
    };
    const std::string good = R"({"password":"correct horse"})", bad = R"({"password":"wrong horse"})";
    setPassword(access::hashPassword("correct horse"));

    // Tailnet: blocked until the password is right, except for the routes other hosts call.
    auto blocked = tailnet("GET", "/api/peers");
    CHECK(blocked.status == 401 && blocked.body.find("\"passwordRequired\":true") != std::string::npos);
    CHECK(tailnet("GET", "/api/peers", "tr_access=").status == 401);
    CHECK(tailnet("GET", "/api/peers", "tr_access=guess").status == 401);
    CHECK(tailnet("GET", "/api/device").status == 404); // Reaches routing, this server registers no such route.
    CHECK(tailnet("POST", "/api/auth", {}, "{}").status == 401);
    CHECK(tailnet("POST", "/api/auth", {}, bad).status == 401);
    auto granted = tailnet("POST", "/api/auth", {}, good);
    const std::string cookie = cookieFrom(granted, "tr_access");
    CHECK(granted.status == 200 && !cookie.empty());
    CHECK(granted.headers.find("HttpOnly") != std::string::npos && granted.headers.find("Secure") != std::string::npos);
    CHECK(tailnet("GET", "/api/peers", cookie).status == 200);
    CHECK(rawRequest(mainPort, "GET", "/api/peers", state.localHost, {{"X-TailRemote-Local", state.localKey}}).status == 200);

    // LAN: the access code comes first, then the password.
    CHECK(direct("POST", "/api/auth", {}, good).status == 401);
    CHECK(cookieFrom(direct("POST", "/api/auth", {}, good), "tr_access").empty());
    CHECK(direct("GET", "/api/status", codeCookie).status == 401);
    const std::string directGrant = cookieFrom(direct("POST", "/api/auth", codeCookie, good), "tr_access");
    CHECK(!directGrant.empty());
    CHECK(direct("GET", "/api/status", codeCookie + "; " + directGrant).status == 404); // Past the gate, no such route here.
    CHECK(direct("GET", "/api/status", directGrant).status == 401);

    // An idle grant expires, and an open session keeps its own alive.
    {
        std::lock_guard lock(state.mutex);
        for (auto& [id, lastUsed] : state.accessGrants) lastUsed -= std::chrono::minutes(11);
    }
    CHECK(tailnet("GET", "/api/peers", cookie).status == 401);
    {
        std::lock_guard lock(state.mutex);
        Active active;
        active.accessGrant = cookie.substr(std::strlen("tr_access="));
        state.sessions.emplace("watching", active);
    }
    expireAuthFailures(state);
    CHECK(tailnet("GET", "/api/peers", cookie).status == 200);
    {
        std::lock_guard lock(state.mutex);
        CHECK(state.accessGrants.size() == 1);
        state.sessions.clear();
    }

    // Five misses lock this viewer out, even with the right password and at the same moment.
    std::atomic<int> refused{0};
    std::vector<std::thread> guesses;
    for (int i = 0; i < 8; ++i) guesses.emplace_back([&] { if (tailnet("POST", "/api/auth", {}, bad).status == 429) ++refused; });
    for (auto& guess : guesses) guess.join();
    CHECK(refused == 3);
    auto limited = tailnet("POST", "/api/auth", {}, good);
    CHECK(limited.status == 429 && limited.headers.find("Retry-After") != std::string::npos);

    // A new password ends old grants, a damaged record stays closed, no password opens the host again.
    setPassword(access::hashPassword("another one"));
    CHECK(tailnet("GET", "/api/peers", cookie).status == 401);
    CHECK(tailnet("POST", "/api/auth", {}, good).status == 401);
    setPassword("unreadable");
    CHECK(tailnet("POST", "/api/auth", {}, good).status == 401);
    setPassword({});
    CHECK(tailnet("GET", "/api/peers").status == 200);
    return 0;
}

} // namespace

int main() {
    CHECK(testPasswordRecord() == 0);
    HostState state;
    state.test = false;
    state.peerCache.setTtl(std::chrono::milliseconds(100));
    state.localKey = settings::generateLocalKey();
    state.net.authority = "win.ts.net:7443";
    state.net.selfIps = {"100.64.0.10"};
    TailnetPeer viewerPeer;
    viewerPeer.id = "viewer-phone";
    viewerPeer.name = "Phone";
    viewerPeer.dns = "phone.ts.net";
    viewerPeer.os = "iOS";
    viewerPeer.online = true;
    viewerPeer.ips = {"100.64.0.99"};
    state.net.peers.push_back(viewerPeer);

    state.directCfg.enabled = true;
    state.directCfg.token = "A3K9M7";

    std::atomic<bool> trustedProxy{true};
    state.tailscaleProxyVerifier = [&](int, int) { return trustedProxy.load(); };

    http::Server mainSrv;
    CHECK(mainSrv.wsaOk());
    const int mainPort = mainSrv.bind_to_any_port("127.0.0.1");
    CHECK(mainPort > 0);
    state.port = mainPort;
    state.localHost = "127.0.0.1:" + std::to_string(mainPort);
    state.local = [&](const Req& r) {
        if (r.get_header_value("Host") != state.localHost || r.has_header("X-Forwarded-For")) return false;
        return constantTimeEqual(r.get_header_value("X-TailRemote-Local"), state.localKey);
    };

    registerTailnetAuth(mainSrv, state);
    registerPeersRoute(mainSrv, state);
    mainSrv.Post("/api/settings", [&](const Req& r, Res& res) {
        if (!state.local(r)) return replyError(res, "Local settings required", 403);
        auto doc = MutJsonDoc::object();
        doc.root().set("ok", true);
        reply(res, doc);
    });

    http::Server directSrv;
    CHECK(directSrv.wsaOk());
    const int directPort = directSrv.bind_to_any_port("127.0.0.1");
    CHECK(directPort > 0);
    registerDirectAuth(directSrv, state);
    registerPeersRoute(directSrv, state);

    SlowPeer slow;
    CHECK(slow.start());
    TailnetPeer slowNode;
    slowNode.id = "slow-peer";
    slowNode.dns = "127.0.0.1";
    slowNode.os = "linux";
    state.net.peers.push_back(slowNode);

    int probesPerSweep = 0;
    {
        PeerCache baseline;
        baseline.get({slowNode});
        probesPerSweep = slow.probes.load();
        CHECK(probesPerSweep > 0);
    }
    slow.probes = 0;

    std::thread mainThread([&] { mainSrv.listen_after_bind(); });
    std::thread directThread([&] { directSrv.listen_after_bind(); });

    int rc = 0;
    do {
        std::atomic<int> successes{0};
        std::vector<std::thread> callers;
        for (int i = 0; i < 8; ++i) callers.emplace_back([&] {
            auto response = rawRequest(mainPort, "GET", "/api/peers", state.localHost,
                                       {{"X-TailRemote-Local", state.localKey}});
            if (response.status == 200) ++successes;
        });
        for (auto& caller : callers) caller.join();
        if (successes != 8 || slow.probes != probesPerSweep) {
            std::fprintf(stderr, "FAIL: cold success=%d probes=%d\n", successes.load(), slow.probes.load());
            rc = 1; break;
        }
        // 1. Local panel request -> 200
        auto rLocal = rawRequest(mainPort, "GET", "/api/peers", state.localHost,
                                 {{"X-TailRemote-Local", state.localKey}});
        auto localJson = JsonDoc::parse(rLocal.body);
        if (rLocal.status != 200 || !localJson || !localJson.root().isArray()) {
            std::fprintf(stderr, "FAIL: local /api/peers status=%d body=%s\n", rLocal.status, rLocal.body.c_str());
            rc = 1;
            break;
        }

        if (slow.probes != probesPerSweep) {
            std::fprintf(stderr, "FAIL: warm probes=%d expected=%d\n", slow.probes.load(), probesPerSweep);
            rc = 1; break;
        }
        auto manual = rawRequest(mainPort, "GET", "/api/peers?refresh=1", state.localHost,
                                  {{"X-TailRemote-Local", state.localKey}});
        if (manual.status != 200) {
            std::fprintf(stderr, "FAIL: manual refresh status=%d\n", manual.status);
            rc = 1; break;
        }
        for (int i = 0; i < 8; ++i)
            rawRequest(mainPort, "GET", "/api/peers?refresh=1", state.localHost,
                       {{"X-TailRemote-Local", state.localKey}});
        for (int i = 0; i < 500 && slow.probes < 2 * probesPerSweep; ++i) Sleep(10);
        Sleep(400);
        if (slow.probes != 2 * probesPerSweep) {
            std::fprintf(stderr, "FAIL: manual probes=%d expected=%d\n", slow.probes.load(), 2 * probesPerSweep);
            rc = 1; break;
        }
        Sleep(150);
        auto stale = rawRequest(mainPort, "GET", "/api/peers", state.localHost,
                                 {{"X-TailRemote-Local", state.localKey}});
        if (stale.status != 200) {
            std::fprintf(stderr, "FAIL: stale refresh status=%d\n", stale.status);
            rc = 1; break;
        }
        for (int i = 0; i < 500 && slow.probes < 3 * probesPerSweep; ++i) Sleep(10);
        Sleep(400);
        if (slow.probes != 3 * probesPerSweep) {
            std::fprintf(stderr, "FAIL: stale probes=%d expected=%d\n", slow.probes.load(), 3 * probesPerSweep);
            rc = 1; break;
        }

        // 2. Tailscale-authenticated remote request -> 200
        auto rTailnet = rawRequest(mainPort, "GET", "/api/peers", "win.ts.net:7443",
                                   {{"X-Forwarded-For", "100.64.0.99"}});
        auto tailnetJson = JsonDoc::parse(rTailnet.body);
        if (rTailnet.status != 200 || !tailnetJson || !tailnetJson.root().isArray() || rTailnet.body != rLocal.body) {
            std::fprintf(stderr, "FAIL: tailnet /api/peers status=%d body=%s\n", rTailnet.status, rTailnet.body.c_str());
            rc = 1;
            break;
        }

        // 3. Direct Network authenticated request -> 403
        auto rDirectAuth = rawRequest(directPort, "GET", "/api/peers",
                                      "127.0.0.1:" + std::to_string(directPort),
                                      {{"Cookie", "tr_direct=" + state.directCfg.token}});
        if (rDirectAuth.status != 403) {
            std::fprintf(stderr, "FAIL: direct auth /api/peers status=%d\n", rDirectAuth.status);
            rc = 1;
            break;
        }

        // 4. Direct Network unauthenticated request -> 401/403
        auto rDirectUnauth = rawRequest(directPort, "GET", "/api/peers",
                                        "127.0.0.1:" + std::to_string(directPort));
        if (rDirectUnauth.status != 401 && rDirectUnauth.status != 403) {
            std::fprintf(stderr, "FAIL: direct unauth /api/peers status=%d\n", rDirectUnauth.status);
            rc = 1;
            break;
        }

        // 5. Unauthenticated / untrusted remote requests on main listener -> 403
        auto rNoXff = rawRequest(mainPort, "GET", "/api/peers", "win.ts.net:7443");
        auto rWrongHost = rawRequest(mainPort, "GET", "/api/peers", "other.ts.net:7443",
                                     {{"X-Forwarded-For", "100.64.0.99"}});
        auto rUnknownIp = rawRequest(mainPort, "GET", "/api/peers", "win.ts.net:7443",
                                     {{"X-Forwarded-For", "100.64.0.200"}});
        auto rFunnel = rawRequest(mainPort, "GET", "/api/peers", "win.ts.net:7443",
                                  {{"X-Forwarded-For", "100.64.0.99"}, {"Tailscale-Funnel-Request", "?1"}});
        trustedProxy.store(false);
        auto rUntrustedProxy = rawRequest(mainPort, "GET", "/api/peers", "win.ts.net:7443",
                                          {{"X-Forwarded-For", "100.64.0.99"}});
        trustedProxy.store(true);
        if (rNoXff.status != 403 || rWrongHost.status != 403 || rUnknownIp.status != 403 ||
            rFunnel.status != 403 || rUntrustedProxy.status != 403) {
            std::fprintf(stderr, "FAIL: unauth checks %d %d %d %d %d\n",
                         rNoXff.status, rWrongHost.status, rUnknownIp.status,
                         rFunnel.status, rUntrustedProxy.status);
            rc = 1;
            break;
        }

        // 6. Local-only admin route remains 403 for Tailscale remote viewer
        auto rRemoteSettings = rawRequest(mainPort, "POST", "/api/settings", "win.ts.net:7443",
                                          {{"X-Forwarded-For", "100.64.0.99"},
                                           {"Origin", "https://win.ts.net:7443"},
                                           {"Content-Type", "application/json"}},
                                          "{}");
        if (rRemoteSettings.status != 403) {
            std::fprintf(stderr, "FAIL: remote /api/settings status=%d\n", rRemoteSettings.status);
            rc = 1;
            break;
        }
        rc = testPasswordGate(state, mainPort, directPort);
    } while (false);

    mainSrv.stop();
    directSrv.stop();
    mainThread.join();
    directThread.join();

    if (rc == 0) std::puts("test_peers_auth: PASS");
    return rc;
}
