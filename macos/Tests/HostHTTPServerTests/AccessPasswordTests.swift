import Foundation
import XCTest
@testable import TailRemote

final class AccessPasswordTests: XCTestCase {
    private var root: URL!
    private var server: HostHTTPServer!
    private var runTask: Task<Void, Error>?
    private var mainPort: UInt16 = 0
    private var directPort: UInt16 = 0
    private let passcode = "A3K9M7"
    private let right = #"{"password":"correct horse"}"#
    private let wrong = #"{"password":"wrong horse"}"#

    override func tearDown() async throws {
        if let server { await server.stop() }
        runTask?.cancel()
        unsetenv("TAILREMOTE_SETTINGS_PATH")
        if let root { try? FileManager.default.removeItem(at: root) }
        try await super.tearDown()
    }

    private final class Calls: @unchecked Sendable {
        private let lock = NSLock()
        private var closed: [String] = []
        var beforeOffer: (@Sendable () async -> Void)?
        func close(_ path: String) { lock.withLock { closed.append(path) } }
        var closedPaths: [String] { lock.withLock { closed } }
    }

    private func start(_ calls: Calls = Calls()) async throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("TailRemote-access-\(UUID())")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        try Data("<html><script></script></html>".utf8).write(to: root.appendingPathComponent("index.html"))
        setenv("TAILREMOTE_SETTINGS_PATH", root.appendingPathComponent("settings.json").path, 1)
        let host = await MainActor.run { HostController() }
        server = HostHTTPServer(
            webRoot: root,
            port: 0,
            handler: { req in
                switch (req.method, req.path) {
                case ("POST", "/api/password"): return await host.handle(req)
                case ("POST", "/api/offer"):
                    await calls.beforeOffer?()
                    return try .json(["sessionID": "s1", "sdp": "v=0"])
                case ("DELETE", _): calls.close(req.path)
                default: break
                }
                return try .json(["secret": true])
            },
            createUpload: { _, _, _, _, _, _ in throw PlatformError("unused", status: 500) },
            downloadLookup: { _ in nil },
            tailscaleProxyVerifier: { _, _, _ in true }
        )
        let server = self.server!
        await MainActor.run { host.onAccessPasswordChanged = { await server.setAccessPassword($0) } }
        await server.setRemoteURL(URL(string: "https://mac.ts.net:7443")!)
        runTask = Task { try await server.run() }
        try await server.waitUntilListening()
        let port = await server.listeningPort
        mainPort = try XCTUnwrap(port)
        for candidate in UInt16(17600)...17640 {
            directPort = candidate
            let config = DirectNetworkConfig(enabled: true, port: candidate, token: passcode)
            if (try? await server.configureDirect(config)) != nil { return }
        }
        XCTFail("no free port for the LAN listener")
    }

    private enum Via { case local, tailnet, lan }

    private func call(
        _ via: Via, _ method: String, _ path: String, cookie: String = "", _ body: String = ""
    ) throws -> (status: Int, body: String, cookie: String?) {
        var lines = ["\(method) \(path) HTTP/1.1", "Connection: close", "Cookie: \(cookie)", "Content-Length: \(body.utf8.count)"]
        switch via {
        case .local: lines += ["Host: 127.0.0.1:\(mainPort)", "Origin: http://127.0.0.1:\(mainPort)", "X-TailRemote-Local: \(server.localKey)"]
        case .tailnet: lines += ["Host: mac.ts.net:7443", "Origin: https://mac.ts.net:7443", "X-Forwarded-For: 100.64.0.99"]
        case .lan: lines += ["Host: 127.0.0.1:\(directPort)", "Origin: http://127.0.0.1:\(directPort)"]
        }
        let client = try TCPClient(host: "127.0.0.1", port: via == .lan ? directPort : mainPort)
        try client.write(lines.joined(separator: "\r\n") + "\r\n\r\n" + body)
        let response = try client.response()
        return (response.status, String(decoding: response.body, as: UTF8.self), response.headers["set-cookie"])
    }

    private func grant(_ cookie: String?) throws -> String {
        String(try XCTUnwrap(cookie).prefix { $0 != ";" })
    }

    func testRecord() throws {
        XCTAssertFalse(AccessPassword.isValid("12345"))
        XCTAssertTrue(AccessPassword.isValid("123456"))
        XCTAssertFalse(AccessPassword.isValid("비밀"))
        XCTAssertFalse(AccessPassword.isValid(String(repeating: "a", count: 257)))
        let record = try XCTUnwrap(AccessPassword.hash("correct horse"))
        XCTAssertFalse(record == AccessPassword.hash("correct horse"))
        XCTAssertTrue(AccessPassword.matches("correct horse", record: record))
        XCTAssertFalse(AccessPassword.matches("correct horsf", record: record))
        XCTAssertFalse(AccessPassword.matches("", record: record))
        // Same vector as linux/tests/test_local_auth.c, so the hosts keep one format.
        XCTAssertTrue(AccessPassword.matches("tailremote", record: "pbkdf2-sha256-600000:"
            + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:"
            + "cc0ae7097450dacde68f88e8d40424bda154cc99f22606b0f2e25d859967eeb2"))

        root = FileManager.default.temporaryDirectory.appendingPathComponent("TailRemote-access-\(UUID())")
        let file = root.appendingPathComponent("access.key")
        XCTAssertEqual(AccessPassword.load(from: file), "")
        try AccessPassword.save(record, to: file)
        XCTAssertEqual(AccessPassword.load(from: file), record)
        let mode = try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)
        // Damaged or unreadable: still locked, never open.
        try Data().write(to: file)
        XCTAssertFalse(AccessPassword.load(from: file).isEmpty)
        XCTAssertFalse(AccessPassword.matches("correct horse", record: AccessPassword.load(from: file)))
        try AccessPassword.save("", to: file)
        XCTAssertEqual(AccessPassword.load(from: file), "")
        try AccessPassword.save("", to: file)
    }

    func testGate() async throws {
        try await start()
        let code = "tr_direct=\(passcode)"

        // Only the Mac itself may set it.
        XCTAssertEqual(try call(.tailnet, "POST", "/api/password", right).status, 403)
        XCTAssertEqual(try call(.lan, "POST", "/api/password", cookie: code, right).status, 403)
        XCTAssertEqual(try call(.local, "POST", "/api/password", "{}").status, 400)
        XCTAssertEqual(try call(.local, "POST", "/api/password", #"{"password":"12345"}"#).status, 400)
        XCTAssertEqual(try call(.tailnet, "GET", "/api/status").status, 200)
        XCTAssertTrue(try call(.tailnet, "GET", "/").body.contains("secret"))
        XCTAssertEqual(try call(.local, "POST", "/api/password", right).status, 200)
        XCTAssertEqual(try call(.local, "GET", "/api/status").status, 200)

        // Tailnet: every route but the host-to-host ones waits for the password, and the page leaks nothing.
        for path in ["/api/status", "/api/peers", "/api/clipboard", "/api/files/download", "/api/nope"] {
            let reply = try call(.tailnet, "GET", path, cookie: "tr_access=0")
            XCTAssertEqual(reply.status, 401)
            XCTAssertTrue(reply.body.contains("passwordRequired"))
        }
        XCTAssertEqual(try call(.tailnet, "POST", "/api/files/upload", "x").status, 401)
        XCTAssertEqual(try call(.tailnet, "POST", "/api/offer", "{}").status, 401)
        XCTAssertEqual(try call(.tailnet, "GET", "/api/device").status, 200)
        let page = try call(.tailnet, "GET", "/")
        XCTAssertEqual(page.status, 200)
        XCTAssertFalse(page.body.contains("secret"))
        let miss = try call(.tailnet, "POST", "/api/auth", wrong)
        XCTAssertEqual(miss.status, 401)
        XCTAssertTrue(miss.body.contains("unlock-incorrect"))
        XCTAssertNil(miss.cookie)
        let login = try call(.tailnet, "POST", "/api/auth", right)
        XCTAssertEqual(login.status, 200)
        XCTAssertTrue(login.cookie?.contains("Secure") == true)
        let tailnet = try grant(login.cookie)
        XCTAssertEqual(try call(.tailnet, "GET", "/api/status", cookie: tailnet).status, 200)
        XCTAssertTrue(try call(.tailnet, "GET", "/", cookie: tailnet).body.contains("secret"))

        // LAN: the passcode alone is not enough, and the password cannot be tried without it.
        XCTAssertEqual(try call(.lan, "POST", "/api/auth", right).status, 401)
        XCTAssertTrue(try call(.lan, "GET", "/api/status", cookie: code).body.contains("passwordRequired"))
        XCTAssertFalse(try call(.lan, "GET", "/api/status", cookie: tailnet).body.contains("passwordRequired"))
        XCTAssertFalse(try call(.lan, "GET", "/?token=\(passcode)").body.contains("secret"))
        let lanLogin = try call(.lan, "POST", "/api/auth", cookie: code, right)
        XCTAssertEqual(lanLogin.status, 200)
        XCTAssertFalse(lanLogin.cookie?.contains("Secure") == true)
        let lan = "\(code); \(try grant(lanLogin.cookie))"
        XCTAssertEqual(try call(.lan, "GET", "/api/status", cookie: lan).status, 200)

        // An idle grant ends, one with an open session does not.
        XCTAssertEqual(try call(.tailnet, "POST", "/api/offer", cookie: tailnet, "{}").status, 200)
        await server.refreshGrants(openSessions: ["s1"], now: Date().addingTimeInterval(660))
        XCTAssertEqual(try call(.tailnet, "GET", "/api/status", cookie: tailnet).status, 200)
        XCTAssertEqual(try call(.lan, "GET", "/api/status", cookie: lan).status, 401)
        await server.refreshGrants(openSessions: [], now: Date().addingTimeInterval(660))
        XCTAssertEqual(try call(.tailnet, "GET", "/api/status", cookie: tailnet).status, 401)

        // The sixth guess in a minute is refused, even when right. The passcode does not reset the count.
        for _ in 0..<5 { XCTAssertEqual(try call(.lan, "POST", "/api/auth", cookie: code, wrong).status, 401) }
        XCTAssertEqual(try call(.lan, "POST", "/api/auth", #"{"token":"\#(passcode)"}"#).status, 200)
        XCTAssertEqual(try call(.lan, "POST", "/api/auth", cookie: code, right).status, 429)

        // A new password ends earlier grants and the limit. Removing it opens the host again.
        let second = try grant(try call(.tailnet, "POST", "/api/auth", right).cookie)
        XCTAssertEqual(try call(.local, "POST", "/api/password", #"{"password":"another one"}"#).status, 200)
        XCTAssertEqual(try call(.tailnet, "GET", "/api/status", cookie: second).status, 401)
        XCTAssertEqual(try call(.lan, "POST", "/api/auth", cookie: code, #"{"password":"another one"}"#).status, 200)
        XCTAssertEqual(try call(.local, "POST", "/api/password", #"{"password":""}"#).status, 200)
        XCTAssertEqual(try call(.tailnet, "GET", "/api/status").status, 200)
        XCTAssertEqual(AccessPassword.load(), "")
    }

    func testPasswordSetWhileAnOfferIsAnswered() async throws {
        let calls = Calls()
        try await start(calls)
        let server = self.server!
        calls.beforeOffer = { await server.setAccessPassword("changed") }
        let reply = try call(.tailnet, "POST", "/api/offer", "{}")
        XCTAssertEqual(reply.status, 401)
        XCTAssertFalse(reply.body.contains("sdp"))
        XCTAssertEqual(calls.closedPaths, ["/api/sessions/s1"])
    }
}
