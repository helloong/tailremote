import Foundation

extension HostHTTPServer {
    private static let accessCookieName = "tr_access"
    /// A viewer that stays disconnected this long has to enter the password again.
    private static let grantIdleSeconds: TimeInterval = 600
    private static let maxGrants = 64

    /// TailRemote hosts call these on each other without a password. They carry no desktop content:
    /// discovery, ending the caller's own sessions, and the wake relay.
    static func needsPassword(_ path: String) -> Bool {
        path.hasPrefix("/api/") && !["/api/auth", "/api/device", "/api/control-state", "/api/wake"].contains(path)
    }

    static let passwordRequired = passwordError("Password required.", status: 401, code: "unlock-password")

    private static func passwordError(
        _ message: String, status: Int, code: String, extraHeaders: [String: String] = [:]
    ) -> HostResponse {
        let fields: [String: Any] = ["error": message, "code": code, "authRequired": true, "passwordRequired": true]
        return (try? .json(fields, status: status, extraHeaders: extraHeaders)) ?? .error(message, status: status)
    }

    func setAccessPassword(_ record: String) {
        accessPassword = record
        accessGrants.removeAll()
        sessionGrants.removeAll()
        clearAllAuthFailures()
    }

    func accessGranted(_ request: HTTPRequest) -> Bool {
        if accessPassword.isEmpty { return true }
        guard let id = cookie(Self.accessCookieName, in: request), let lastUsed = accessGrants[id],
              Date().timeIntervalSince(lastUsed) < Self.grantIdleSeconds else { return false }
        accessGrants[id] = Date()
        return true
    }

    /// The password may have changed while the offer was being answered.
    func finishOffer(_ response: HostResponse, for request: HTTPRequest) async -> HostResponse {
        guard response.status == 200,
              let id = (try? JSONObject.decode(response.body))?["sessionID"] as? String else { return response }
        guard accessGranted(request) else {
            _ = try? await handler(HostRequest(
                method: "DELETE", path: "/api/sessions/\(id)", body: Data(), local: true,
                direct: false, directToken: nil, clientIP: nil, hostHeader: nil
            ))
            return Self.passwordRequired
        }
        if let grant = cookie(Self.accessCookieName, in: request), accessGrants[grant] != nil {
            sessionGrants[id] = grant
        }
        return response
    }

    /// Watching the desktop sends no requests, so an open session keeps its own grant alive.
    func refreshGrants(openSessions: Set<String>, now: Date = Date()) {
        sessionGrants = sessionGrants.filter { openSessions.contains($0.key) }
        for id in sessionGrants.values where accessGrants[id] != nil { accessGrants[id] = now }
        accessGrants = accessGrants.filter { now.timeIntervalSince($0.value) < Self.grantIdleSeconds }
    }

    func answerPassword(_ password: String, clientIP: String, secure: Bool) async -> HostResponse {
        let ok = Data(#"{"ok":true}"#.utf8)
        let record = accessPassword
        if record.isEmpty { return HostResponse(status: 200, type: "application/json", body: ok) }
        // Counted apart from passcode misses, so knowing the passcode does not reset password guesses.
        let peer = "pw " + clientIP
        if let retryAfter = rateLimitRetryAfter(peer) {
            return Self.passwordError(
                "Too many attempts. Try again in a minute.", status: 429, code: "unlock-limited",
                extraHeaders: ["Retry-After": String(retryAfter)]
            )
        }
        // Recorded before the slow check so parallel guesses cannot slip past the limit. Success clears it.
        recordAuthFailure(peer)
        guard await Task.detached(operation: { AccessPassword.matches(password, record: record) }).value else {
            return Self.passwordError("Incorrect password.", status: 401, code: "unlock-incorrect")
        }
        guard record == accessPassword else { return Self.passwordRequired }
        let id = LocalKeyStore.generateKey()
        guard !id.isEmpty else { return .error("Could not start a session.", status: 500) }
        if accessGrants.count >= Self.maxGrants,
           let oldest = accessGrants.min(by: { $0.value < $1.value })?.key {
            accessGrants[oldest] = nil
        }
        accessGrants[id] = Date()
        clearAuthFailures(peer)
        // No Max-Age: closing the browser forgets it.
        return HostResponse(status: 200, type: "application/json", body: ok, extraHeaders: [
            "Set-Cookie": "\(Self.accessCookieName)=\(id); HttpOnly; SameSite=Lax; Path=/" + (secure ? "; Secure" : "")
        ])
    }

    func handleTailnetAuth(_ request: HTTPRequest, clientIP: String?) async -> HostResponse {
        guard let body = try? await request.readBodyData(maxBytes: 4096),
              let password = (try? JSONObject.decode(body))?["password"] as? String else {
            return Self.passwordRequired
        }
        return await answerPassword(password, clientIP: clientIP ?? request.clientIP, secure: true)
    }
}
