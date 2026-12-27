import CommonCrypto
import Darwin
import Foundation

/// The optional password viewers enter before they can connect, kept as a salted PBKDF2-HMAC-SHA256 record.
enum AccessPassword {
    static let minLength = 6
    private static let maxBytes = 256
    private static let prefix = "pbkdf2-sha256-600000:"
    private static let iterations: UInt32 = 600_000

    static var defaultURL: URL {
        SettingsStore.defaultURL.deletingLastPathComponent().appendingPathComponent("access.key")
    }

    static func isValid(_ password: String) -> Bool {
        password.unicodeScalars.count >= minLength && password.utf8.count <= maxBytes
    }

    /// Nil when the system cannot make a salt or a key.
    static func hash(_ password: String) -> String? {
        let salt = LocalKeyStore.generateKey()
        guard !salt.isEmpty, let key = derive(password, salt: salt) else { return nil }
        return "\(prefix)\(salt):\(key)"
    }

    /// False for a record this version cannot read, so a damaged one keeps viewers out.
    static func matches(_ password: String, record: String) -> Bool {
        guard password.utf8.count <= maxBytes, record.hasPrefix(prefix) else { return false }
        let parts = record.dropFirst(prefix.count).split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 2, parts.allSatisfy(LocalKeyStore.isValidKey),
              let key = derive(password, salt: parts[0]) else { return false }
        return DirectNetworkConfig.constantTimeEqual(key, parts[1])
    }

    /// Empty when no password is set. A file that exists but cannot be read gives text no password matches.
    static func load(from url: URL = defaultURL) -> String {
        var info = stat()
        if Darwin.lstat(url.path, &info) != 0 && (errno == ENOENT || errno == ENOTDIR) { return "" }
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return "unreadable" }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        guard Darwin.fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == geteuid(),
              let data = try? file.read(upToCount: 512) else { return "unreadable" }
        let record = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        return record.isEmpty ? "unreadable" : record
    }

    /// An empty record removes the password.
    static func save(_ record: String, to url: URL = defaultURL) throws {
        if record.isEmpty {
            guard Darwin.unlink(url.path) == 0 || errno == ENOENT else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
            return
        }
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        try writeAtomicPrivateFile(Data((record + "\n").utf8), to: url)
    }

    private static func derive(_ password: String, salt: String) -> String? {
        let secret = password.utf8.map { CChar(bitPattern: $0) }
        let saltBytes = Array(salt.utf8)
        var key = [UInt8](repeating: 0, count: 32)
        let status = CCKeyDerivationPBKDF(
            CCPBKDFAlgorithm(kCCPBKDF2), secret, secret.count, saltBytes, saltBytes.count,
            CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), iterations, &key, key.count
        )
        guard status == kCCSuccess else { return nil }
        return key.map { String(format: "%02x", $0) }.joined()
    }
}
