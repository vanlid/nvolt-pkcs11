import Darwin
import Foundation
import LocalAuthentication
import Observation
import SwiftUI

/// The app lock's texts (the same meaning on Android, which says "fingerprint").
enum AppLockText {
    static let toggle = "Lock app with Face ID"
    static let footer = "Asks for Face ID when pqvolt opens and after 1 minute in the background, before any repo, "
        + "project, environment or key name is shown. Unlocking an environment still asks for its own Face ID."
    static let reason = "Unlock pqvolt"
    static let enableReason = "Turn on the app lock"
    static let locked = "pqvolt is locked"
    static let unlockButton = "Unlock"
    static func failed(_ why: String) -> String { "Not unlocked: \(why)" }
    static func notEnabled(_ why: String) -> String { "The app lock stays off: \(why)" }
}

/// Where the setting lives: the app's usual preferences (UserDefaults). Only
/// a Bool, never a secret.
@MainActor
protocol AppLockStore: AnyObject {
    var enabled: Bool { get set }
}

@MainActor
final class DefaultsAppLockStore: AppLockStore {
    static let key = "appLockEnabled"
    var enabled: Bool {
        get { UserDefaults.standard.bool(forKey: Self.key) }
        set { UserDefaults.standard.set(newValue, forKey: Self.key) }
    }
}

@MainActor
final class MemoryAppLockStore: AppLockStore {
    var enabled: Bool
    init(enabled: Bool = false) { self.enabled = enabled }
}

/// The system prompt that unlocks the app.
protocol AppLockAuth: Sendable {
    /// Throws when cancelled or failed.
    func authenticate(reason: String) async throws
}

/// Face ID / Touch ID with the system's own passcode fallback
/// (`.deviceOwnerAuthentication`): the app lock only hides names, and a
/// device whose Face ID is gone or locked out must not lock the user out of
/// the app for good. The vault unlock stays biometrics-only (its SE key is
/// `biometryCurrentSet`).
struct LiveAppLockAuth: AppLockAuth {
    func authenticate(reason: String) async throws {
        let ctx = LAContext()
        defer { ctx.invalidate() }
        // N8: the prompt's `.inactive` keeps the app's typed drafts.
        _ = try await BiometricPrompt.showing {
            try await ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        }
    }
}

/// UI tests and unit tests: no hardware. `error` makes every prompt fail.
struct FakeAppLockAuth: AppLockAuth {
    var error: Error?
    func authenticate(reason: String) async throws {
        if let error { throw error }
    }
}

/// Optional app lock (rc1 A11): off by default. On: the app is locked when it
/// starts and again after `grace` seconds in the background; while locked a
/// cover with an Unlock button hides everything (sheets too). The first
/// foreground after a lock asks once on its own; after a cancel or failure
/// only the Unlock button asks again (no prompt loop: the prompt itself makes
/// the app inactive and active again).
///
/// It stores nothing but the on/off setting, and it does not unlock any
/// environment: vault unlocks keep their own Face ID (their key operation
/// needs it).
@MainActor
@Observable
final class AppLock {
    /// About a minute in the background.
    static let grace: Double = 60

    private(set) var enabled: Bool
    private(set) var locked: Bool
    /// The prompt is up.
    private(set) var prompting = false
    /// Why the last unlock failed (cover), nil after a cancel or success.
    private(set) var failure: String?
    /// Why turning it on failed (Settings).
    private(set) var settingMessage: String?

    /// The next `.active` asks on its own (after a lock); cleared when asked.
    private var promptPending: Bool
    /// When the app went to the background (monotonic clock that keeps
    /// running while the device sleeps); nil while in front.
    private var backgroundAt: Double?

    private let store: AppLockStore
    private let auth: AppLockAuth
    private let now: () -> Double

    init(store: AppLockStore, auth: AppLockAuth, now: @escaping () -> Double = AppLock.monotonicSeconds) {
        self.store = store
        self.auth = auth
        self.now = now
        enabled = store.enabled
        locked = store.enabled
        promptPending = store.enabled
    }

    /// Darwin's CLOCK_MONOTONIC keeps counting while the device sleeps.
    nonisolated static func monotonicSeconds() -> Double {
        Double(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1_000_000_000
    }

    static func live() -> AppLock { AppLock(store: DefaultsAppLockStore(), auth: LiveAppLockAuth()) }

    /// Sets the lock state for `phase` (before the frame is drawn). Call
    /// `promptIfPending` after it for `.active`.
    func scenePhaseChanged(_ phase: ScenePhase) {
        guard enabled else { return }
        switch phase {
        case .background:
            if backgroundAt == nil { backgroundAt = now() }
        case .active:
            guard let since = backgroundAt else { return }
            backgroundAt = nil
            let away = now() - since
            // A clock that went backwards locks too.
            if away < 0 || away >= Self.grace { lockNow() }
        default:
            break // .inactive: app switcher, Control Center, our own prompts
        }
    }

    /// The one automatic prompt after a lock (app start, back after the grace).
    func promptIfPending() async {
        guard locked, promptPending, !prompting else { return }
        promptPending = false
        await unlock()
    }

    /// The cover's Unlock button (and the automatic prompt).
    func unlock() async {
        guard locked, !prompting else { return }
        prompting = true
        defer { prompting = false }
        do {
            try await auth.authenticate(reason: AppLockText.reason)
            locked = false
            failure = nil
        } catch {
            failure = Self.reason(error).map(AppLockText.failed)
        }
    }

    /// Settings toggle. On: one prompt first (it must work before the app
    /// can lock itself); on cancel or failure it stays off and says why.
    /// Off: no prompt (the app is unlocked already).
    func setEnabled(_ on: Bool) async {
        settingMessage = nil
        guard on else {
            enabled = false
            store.enabled = false
            locked = false
            promptPending = false
            backgroundAt = nil
            return
        }
        guard !enabled, !prompting else { return }
        prompting = true
        defer { prompting = false }
        do {
            try await auth.authenticate(reason: AppLockText.enableReason)
        } catch {
            settingMessage = AppLockText.notEnabled(Self.reason(error) ?? "cancelled")
            return
        }
        enabled = true
        store.enabled = true
    }

    private func lockNow() {
        locked = true
        promptPending = true
        failure = nil
    }

    /// Why the prompt failed, in our own words where we have them; nil for
    /// a cancel (the cover just offers Unlock again).
    nonisolated static func reason(_ error: Error) -> String? {
        let hw = HWError.classify(error, machineID: "")
        switch hw {
        case .cancelled: return nil
        case .authFailed: return "not recognised"
        case .unavailable: return LiveBiometryCheck.reason(error) ?? "biometrics unavailable"
        default: return "failed"
        }
    }
}

/// What is over the app while it is locked or not in front: the privacy
/// cover, plus the Unlock button while locked.
struct AppLockCover: View {
    @Environment(AppLock.self) private var lock

    var body: some View {
        ZStack {
            Rectangle().fill(.regularMaterial)
            VStack(spacing: 12) {
                Image(systemName: "lock.shield").font(.system(size: 56))
                Text(Brand.name).font(.title2.bold())
                if lock.locked {
                    Text(AppLockText.locked)
                        .accessibilityIdentifier("appLockedText")
                    if let failure = lock.failure {
                        Text(failure)
                            .font(.footnote)
                            .multilineTextAlignment(.center)
                            .accessibilityIdentifier("appLockFailure")
                    }
                    Button(AppLockText.unlockButton) { Task { await lock.unlock() } }
                        .buttonStyle(.borderedProminent)
                        .disabled(lock.prompting)
                        .accessibilityIdentifier("appUnlockButton")
                }
            }
            .foregroundStyle(.secondary)
            .padding()
        }
        .ignoresSafeArea()
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("privacyCover")
    }
}
