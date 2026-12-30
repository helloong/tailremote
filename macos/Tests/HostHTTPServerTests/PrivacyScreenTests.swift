import XCTest
@testable import TailRemote

@MainActor
final class PrivacyScreenTests: XCTestCase {
    private final class Fake {
        var canLock = true, gammaWorks = true, secured = false, locksWork = false
        var locks = 0, restores = 0
        var viewers = 1
        var changes: [PrivacyScreen.State] = []
    }

    private func make(_ fake: Fake) -> PrivacyScreen {
        let screen = PrivacyScreen(platform: .init(
            canLock: { fake.canLock },
            blackOut: { fake.gammaWorks },
            restore: { fake.restores += 1 },
            isSecured: { fake.secured },
            lock: {
                fake.locks += 1
                if fake.locksWork { fake.secured = true }
            }
        ))
        screen.viewerCount = { fake.viewers }
        screen.onChange = { fake.changes.append($0) }
        return screen
    }

    func testStaysBlackUntilTheLockIsConfirmed() {
        let fake = Fake()
        let screen = make(fake)
        XCTAssertEqual(screen.set(true), .on)
        fake.viewers = 0
        screen.tick(now: 100)
        screen.tick(now: 109)
        XCTAssertEqual(fake.locks, 0)
        screen.tick(now: 110)
        XCTAssertEqual(fake.locks, 1)
        XCTAssertEqual(screen.state, .on)
        XCTAssertEqual(fake.restores, 0)
        screen.tick(now: 114)
        XCTAssertEqual(fake.locks, 1)
        screen.tick(now: 115)
        XCTAssertEqual(fake.locks, 2)
        fake.secured = true
        screen.tick(now: 116)
        XCTAssertEqual(screen.state, .off)
        XCTAssertEqual(fake.restores, 1)
        XCTAssertEqual(fake.changes, [.on, .off])
    }

    func testReconnectingViewerRestartsTheGracePeriod() {
        let fake = Fake()
        let screen = make(fake)
        XCTAssertEqual(screen.set(true), .on)
        fake.viewers = 0
        screen.tick(now: 100)
        fake.viewers = 1
        screen.tick(now: 105)
        fake.viewers = 0
        screen.tick(now: 106)
        screen.tick(now: 115)
        XCTAssertEqual(fake.locks, 0)
        XCTAssertEqual(screen.set(false), .off)
        XCTAssertEqual(fake.locks, 0)
    }

    func testRefusesWithoutRemoteUnlockAndReportsDisplaysThatStayVisible() {
        let fake = Fake()
        fake.canLock = false
        let screen = make(fake)
        XCTAssertEqual(screen.set(true), .needsRemoteUnlock)
        XCTAssertEqual(screen.state, .off)
        fake.canLock = true
        fake.gammaWorks = false
        XCTAssertEqual(screen.set(true), .partlyVisible)
        fake.gammaWorks = true
        screen.tick(now: 1)
        XCTAssertEqual(fake.changes, [.partlyVisible, .on])
        XCTAssertEqual(Array(BinaryControlFrame.encodePrivacyScreen(.partlyVisible)), [0x18, 3])
        XCTAssertEqual(screen.set(false), .off)
    }

    func testQuittingLocksOnlyWhenTheScreenIsBlackAndUnlocked() {
        let fake = Fake()
        let screen = make(fake)
        screen.lockBeforeQuit()
        XCTAssertEqual(fake.locks, 0)
        XCTAssertEqual(screen.set(true), .on)
        fake.locksWork = true
        screen.lockBeforeQuit()
        XCTAssertEqual(fake.locks, 1)
        screen.lockBeforeQuit()
        XCTAssertEqual(fake.locks, 1)
        XCTAssertEqual(screen.set(false), .off)
    }
}
