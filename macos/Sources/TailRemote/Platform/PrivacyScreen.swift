import CoreGraphics
import Darwin
import Foundation

/// Blacks out the physical displays while a viewer works. Screen capture is taken before the gamma table, so viewers still see the desktop.
/// macOS restores the gamma table by itself if the app crashes.
@MainActor
final class PrivacyScreen {
    /// Second byte of the 0x18 control frame.
    enum State: UInt8 {
        case off = 0, on = 1, needsRemoteUnlock = 2, partlyVisible = 3
    }

    struct Platform {
        var canLock: @MainActor () -> Bool = { PrivacyScreen.lockScreen != nil && PrivilegedDaemonService.service.status == .enabled }
        /// False when a display has no gamma table to black out.
        var blackOut: @MainActor () -> Bool = PrivacyScreen.blackOutDisplays
        var restore: @MainActor () -> Void = CGDisplayRestoreColorSyncSettings
        var isSecured: @MainActor () -> Bool = PrivacyScreen.isSessionSecured
        var lock: @MainActor () -> Void = { _ = PrivacyScreen.lockScreen?() }
    }

    /// Time a dropped viewer has to come back before the Mac is locked.
    static let reconnectGrace: TimeInterval = 10
    /// Asking again while the lock screen is still opening could restart it.
    static let lockRetry: TimeInterval = 5

    private(set) var state = State.off
    var viewerCount: () -> Int = { 0 }
    var onChange: ((State) -> Void)?
    private let platform: Platform
    private var idleSince: TimeInterval?
    private var lockAskedAt: TimeInterval?
    private var loop: Task<Void, Never>?
    private var activity: NSObjectProtocol?

    init(platform: Platform = Platform()) {
        self.platform = platform
    }

    /// Returns the state to report to the viewer that asked.
    func set(_ on: Bool) -> State {
        guard on != (state != .off) else { return state }
        guard on else {
            turnOff()
            return state
        }
        guard platform.canLock() else { return .needsRemoteUnlock }
        // App Nap would delay the lock once the last viewer is gone.
        activity = ProcessInfo.processInfo.beginActivity(options: .userInitiatedAllowingIdleSystemSleep, reason: "Privacy screen")
        idleSince = nil
        lockAskedAt = nil
        state = platform.blackOut() ? .on : .partlyVisible
        loop = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(100))
                guard !Task.isCancelled else { return }
                self?.tick()
            }
        }
        onChange?(state)
        return state
    }

    /// Night Shift, a wake or a new display resets the gamma table, so it is written again on every tick.
    /// The clock keeps running while the Mac sleeps, so a wake after the grace period locks at once.
    func tick(now: TimeInterval = TimeInterval(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1e9) {
        guard state != .off else { return }
        let next: State = platform.blackOut() ? .on : .partlyVisible
        if next != state {
            state = next
            onChange?(next)
        }
        guard viewerCount() == 0 else {
            idleSince = nil
            lockAskedAt = nil
            return
        }
        let since = idleSince ?? now
        idleSince = since
        guard now - since >= Self.reconnectGrace else { return }
        // The displays stay black until the lock is confirmed, so the desktop is never shown.
        if platform.isSecured() {
            turnOff()
        } else if now - (lockAskedAt ?? -.infinity) >= Self.lockRetry {
            lockAskedAt = now
            platform.lock()
        }
    }

    /// Quitting restores the displays, so lock first.
    func lockBeforeQuit() {
        guard state != .off, !platform.isSecured() else { return }
        platform.lock()
        for _ in 0..<20 where !platform.isSecured() { usleep(100_000) }
    }

    private func turnOff() {
        loop?.cancel()
        loop = nil
        if let activity { ProcessInfo.processInfo.endActivity(activity) }
        activity = nil
        state = .off
        platform.restore()
        onChange?(.off)
    }

    private static func blackOutDisplays() -> Bool {
        var ids = [CGDirectDisplayID](repeating: 0, count: 32)
        var count: UInt32 = 0
        guard CGGetOnlineDisplayList(UInt32(ids.count), &ids, &count) == .success else { return false }
        var allBlack = true
        // 0x5456 is the vendor TVVirtualMonitor gives TailRemote's own virtual display.
        for id in ids.prefix(Int(count)) where CGDisplayVendorNumber(id) != 0x5456 {
            let black = CGDisplayGammaTableCapacity(id) > 0 &&
                CGSetDisplayTransferByFormula(id, 0, 0, 1, 0, 0, 1, 0, 0, 1) == .success
            if !black { allBlack = false }
        }
        return allBlack
    }

    /// Locked, or another user's session is on the displays.
    private static func isSessionSecured() -> Bool {
        guard let session = CGSessionCopyCurrentDictionary() as? [String: Any] else { return false }
        return session["CGSSessionScreenIsLocked"] as? Bool == true ||
            session[kCGSessionOnConsoleKey as String] as? Bool == false
    }

    /// The call behind Control-Command-Q. There is no public API for it.
    private static let lockScreen: (@convention(c) () -> Int32)? = {
        guard let login = dlopen("/System/Library/PrivateFrameworks/login.framework/Versions/Current/login", RTLD_LAZY),
              let symbol = dlsym(login, "SACLockScreenImmediate") else { return nil }
        return unsafeBitCast(symbol, to: (@convention(c) () -> Int32).self)
    }()
}
