import LocalAuthentication
import SwiftUI
import XCTest

@testable import Nvolt

/// Counts prompts; `error` makes them fail.
private final class CountingAuth: AppLockAuth, @unchecked Sendable {
    private let lock = NSLock()
    private var _reasons: [String] = []
    var error: Error?
    var reasons: [String] { lock.withLock { _reasons } }
    func authenticate(reason: String) async throws {
        lock.withLock { _reasons.append(reason) }
        if let error { throw error }
    }
}

/// Optional app lock (rc1 A11): off by default; on = locked at start and
/// after a minute in the background, one automatic prompt per lock, a
/// cancel keeps it locked.
@MainActor
final class AppLockTests: XCTestCase {
    private var clock = 1000.0

    private func make(enabled: Bool, auth: CountingAuth = CountingAuth()) -> (AppLock, MemoryAppLockStore, CountingAuth) {
        let store = MemoryAppLockStore(enabled: enabled)
        let lock = AppLock(store: store, auth: auth) { [unowned self] in self.clock }
        return (lock, store, auth)
    }

    func testOffByDefaultNeverLocksOrPrompts() async {
        XCTAssertFalse(MemoryAppLockStore().enabled, "off by default")
        let (lock, _, auth) = make(enabled: false)
        XCTAssertFalse(lock.locked)
        lock.scenePhaseChanged(.background)
        clock += 3600
        lock.scenePhaseChanged(.active)
        await lock.promptIfPending()
        XCTAssertFalse(lock.locked)
        XCTAssertEqual(auth.reasons, [])
    }

    func testLockedAtStartAndOneAutomaticPrompt() async {
        let (lock, _, auth) = make(enabled: true)
        XCTAssertTrue(lock.locked, "locked before anything is shown")
        lock.scenePhaseChanged(.active)
        await lock.promptIfPending()
        XCTAssertFalse(lock.locked)
        XCTAssertEqual(auth.reasons, [AppLockText.reason])
        // The prompt's own inactive -> active: no second prompt.
        lock.scenePhaseChanged(.inactive)
        lock.scenePhaseChanged(.active)
        await lock.promptIfPending()
        XCTAssertEqual(auth.reasons.count, 1)
    }

    func testCancelKeepsLockedAndDoesNotLoop() async {
        let auth = CountingAuth()
        auth.error = HWError.cancelled
        let (lock, _, _) = make(enabled: true, auth: auth)
        await lock.promptIfPending()
        XCTAssertTrue(lock.locked)
        XCTAssertNil(lock.failure, "a cancel shows no error, only Unlock")
        // The cancelled prompt made the app inactive and active again: no new prompt by itself.
        lock.scenePhaseChanged(.inactive)
        lock.scenePhaseChanged(.active)
        await lock.promptIfPending()
        XCTAssertEqual(auth.reasons.count, 1)
        // The Unlock button asks again.
        auth.error = nil
        await lock.unlock()
        XCTAssertFalse(lock.locked)
        XCTAssertEqual(auth.reasons.count, 2)
    }

    func testFailureIsShownAndStaysLocked() async {
        let auth = CountingAuth()
        auth.error = LAError(.biometryLockout)
        let (lock, _, _) = make(enabled: true, auth: auth)
        await lock.unlock()
        XCTAssertTrue(lock.locked)
        XCTAssertEqual(lock.failure, AppLockText.failed("biometry locked out"))
    }

    func testShortBackgroundKeepsUnlocked() async {
        let (lock, _, auth) = make(enabled: true)
        await lock.unlock()
        lock.scenePhaseChanged(.inactive)
        lock.scenePhaseChanged(.background)
        clock += AppLock.grace - 1
        lock.scenePhaseChanged(.inactive)
        lock.scenePhaseChanged(.active)
        await lock.promptIfPending()
        XCTAssertFalse(lock.locked)
        XCTAssertEqual(auth.reasons.count, 1)
    }

    func testMinuteInBackgroundLocksAndPromptsOnce() async {
        let (lock, _, auth) = make(enabled: true)
        await lock.unlock()
        lock.scenePhaseChanged(.background)
        clock += AppLock.grace
        lock.scenePhaseChanged(.active)
        XCTAssertTrue(lock.locked, "locked before the frame")
        await lock.promptIfPending()
        XCTAssertFalse(lock.locked)
        XCTAssertEqual(auth.reasons.count, 2)
    }

    func testInactiveAloneNeverLocks() async {
        let (lock, _, _) = make(enabled: true)
        await lock.unlock()
        lock.scenePhaseChanged(.inactive)
        clock += 3600
        lock.scenePhaseChanged(.active)
        XCTAssertFalse(lock.locked, "app switcher / Control Center: the privacy cover, no lock")
    }

    func testClockGoingBackwardsLocks() async {
        let (lock, _, _) = make(enabled: true)
        await lock.unlock()
        lock.scenePhaseChanged(.background)
        clock -= 5
        lock.scenePhaseChanged(.active)
        XCTAssertTrue(lock.locked)
    }

    func testEnableAsksFirstAndStores() async {
        let (lock, store, auth) = make(enabled: false)
        await lock.setEnabled(true)
        XCTAssertTrue(lock.enabled)
        XCTAssertTrue(store.enabled)
        XCTAssertFalse(lock.locked, "just authenticated")
        XCTAssertEqual(auth.reasons, [AppLockText.enableReason])
    }

    func testEnableCancelledStaysOff() async {
        let auth = CountingAuth()
        auth.error = HWError.cancelled
        let (lock, store, _) = make(enabled: false, auth: auth)
        await lock.setEnabled(true)
        XCTAssertFalse(lock.enabled)
        XCTAssertFalse(store.enabled)
        XCTAssertEqual(lock.settingMessage, AppLockText.notEnabled("cancelled"))
    }

    func testEnableWithoutPasscodeStaysOff() async {
        let auth = CountingAuth()
        auth.error = LAError(.passcodeNotSet)
        let (lock, store, _) = make(enabled: false, auth: auth)
        await lock.setEnabled(true)
        XCTAssertFalse(store.enabled)
        XCTAssertEqual(lock.settingMessage, AppLockText.notEnabled("no device passcode set"))
    }

    func testDisableNeedsNoPromptAndUnlocks() async {
        let (lock, store, auth) = make(enabled: true)
        await lock.unlock()
        await lock.setEnabled(false)
        XCTAssertFalse(store.enabled)
        lock.scenePhaseChanged(.background)
        clock += 3600
        lock.scenePhaseChanged(.active)
        XCTAssertFalse(lock.locked)
        XCTAssertEqual(auth.reasons.count, 1)
    }
}

extension AppLockTests {
    func testNotRecognisedIsShown() async {
        let auth = CountingAuth()
        auth.error = LAError(.authenticationFailed)
        let (lock, _, _) = make(enabled: true, auth: auth)
        await lock.unlock()
        XCTAssertTrue(lock.locked)
        XCTAssertEqual(lock.failure, AppLockText.failed("not recognised"))
    }
}
