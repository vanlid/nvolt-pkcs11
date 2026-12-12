import SwiftUI
import UIKit

@main
struct NvoltApp: App {
    @State private var model: AppModel = Self.makeModel()
    @State private var updates: UpdateModel = Self.makeUpdates()
    @State private var appLock: AppLock = Self.makeAppLock()
    @Environment(\.scenePhase) private var scenePhase

    /// The UI tests (Debug builds) may ask for the fake client; Release
    /// builds always use the real one.
    private static func makeModel() -> AppModel {
        #if DEBUG
        // `-uiTestFixtureVault <dir>`: the real Go client on the iosfixture vault (rc2 item 27 G).
        if ProcessInfo.processInfo.arguments.contains(AppModel.fixtureLaunchArgument),
           let dir = UserDefaults.standard.string(forKey: "uiTestFixtureVault") {
            // `-uiTestFixtureRewrite`: the fixture's rewritten-history vault instead (S0).
            // `-uiTestFixtureSigned`: the fixture's signed vault (25.4).
            return AppModel.fixture(dir: dir,
                                    rewrite: ProcessInfo.processInfo.arguments.contains(AppModel.fixtureRewriteLaunchArgument),
                                    signed: ProcessInfo.processInfo.arguments.contains(AppModel.fixtureSignedLaunchArgument))
        }
        if ProcessInfo.processInfo.arguments.contains(FakeVaultClient.launchArgument) {
            // `-uiTestScanResult <text>` / `-uiTestRewrittenRepo <repo ID>` / `-uiTestGitHubToken <text>`
            // land in the argument domain of UserDefaults.
            // `-uiTestSignedRepo pinned|unpinned`: the fake's signed vault (25.4) already added.
            return AppModel.fake(scanResult: UserDefaults.standard.string(forKey: "uiTestScanResult"),
                                 rewrittenRepo: UserDefaults.standard.string(forKey: "uiTestRewrittenRepo"),
                                 token: UserDefaults.standard.string(forKey: "uiTestGitHubToken"),
                                 confirmCancels: UserDefaults.standard.bool(forKey: "uiTestConfirmCancels"),
                                 signedRepo: UserDefaults.standard.string(forKey: "uiTestSignedRepo"))
        }
        #endif
        return AppModel.live()
    }

    /// Settings > Check for updates (rc3 item 1). UI tests (Debug): `-uiTestUpdate none|available|error`.
    private static func makeUpdates() -> UpdateModel {
        #if DEBUG
        if let mode = UserDefaults.standard.string(forKey: "uiTestUpdate") {
            return UpdateModel(checker: FakeUpdateChecker(mode: mode), channels: MemoryUpdateChannelStore(), isDev: false)
        }
        #endif
        return UpdateModel.live()
    }

    /// Settings > Lock app with Face ID (rc1 A11). UI tests (Debug, fake
    /// client): `-appLockEnabled YES` turns it on (UserDefaults argument
    /// domain) and `-uiTestConfirmCancels YES` makes its prompt cancel too.
    private static func makeAppLock() -> AppLock {
        #if DEBUG
        if ProcessInfo.processInfo.arguments.contains(FakeVaultClient.launchArgument) {
            let cancels = UserDefaults.standard.bool(forKey: "uiTestConfirmCancels")
            return AppLock(store: MemoryAppLockStore(enabled: UserDefaults.standard.bool(forKey: DefaultsAppLockStore.key)),
                           auth: FakeAppLockAuth(error: cancels ? HWError.cancelled : nil))
        }
        #endif
        return AppLock.live()
    }

    /// The cover windows are up while not in front or while locked.
    private var covered: Bool { scenePhase != .active || appLock.locked }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                .environment(updates)
                .environment(appLock)
                // Not in front (app switcher, background, Control Center):
                // master keys zeroed, values dropped (Review Focus 3) ...
                .onChange(of: scenePhase) { _, phase in
                    model.scenePhaseChanged(phase)
                    // App lock (A11): locked before the frame is drawn, then its one automatic prompt.
                    appLock.scenePhaseChanged(phase)
                    PrivacyCoverWindows.update(covered: phase != .active || appLock.locked, lock: appLock)
                    if phase == .active { Task { await appLock.promptIfPending() } }
                }
                .onChange(of: appLock.locked) { PrivacyCoverWindows.update(covered: covered, lock: appLock) }
                // Locked at start: the first prompt once the app is in front.
                .task {
                    PrivacyCoverWindows.update(covered: covered, lock: appLock)
                    if scenePhase == .active { await appLock.promptIfPending() }
                }
                // ... and the app switcher snapshot shows only the cover: over
                // the root here, over sheets, alerts and dialogs too in its own
                // window (review 25.4 D-L3: sheets sit above the root view).
                // While the app is locked the cover stays, with Unlock.
                .overlay {
                    if covered { AppLockCover().environment(appLock) }
                }
        }
    }
}

/// Navigation root: the repo list, every other screen pushed on top, the
/// message banner below all of them.
struct RootView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        NavigationStack(path: $model.path) {
            ReposView()
                .readableWidth()
                .navigationDestination(for: Route.self) { route in
                    Group {
                        switch route {
                        case .repo(let repo): RepoView(repo: repo)
                        // Below the repo screen: its Sync / Push in the toolbar too.
                        case .envs(let repo, let project): EnvsView(repo: repo, project: project).repoActionsToolbar(repo)
                        case .keys(let ref): KeysView(ref: ref).repoActionsToolbar(ref.repo)
                        case .secret(let ref, let key): SecretView(ref: ref, key: key).repoActionsToolbar(ref.repo)
                        case .join(let repo): JoinView(repo: repo)
                        case .grant(let ref): GrantView(ref: ref).repoActionsToolbar(ref.repo)
                        case .repoQR(let repo): RepoQRView(repo: repo)
                        case .machineQR(let repo): MachineQRView(repo: repo)
                        case .machines(let repo): MachinesView(repo: repo).repoActionsToolbar(repo)
                        case .importDotEnv(let ref): ImportDotEnvView(ref: ref).repoActionsToolbar(ref.repo)
                        case .settings: SettingsView()
                        case .license: LicenseView()
                        }
                    }
                    .readableWidth()
                }
        }
        // At most the readable width on a wide iPad (no effect on an iPhone).
        .safeAreaInset(edge: .bottom) { MessageBanner().frame(maxWidth: 760) }
        // One sheet for the whole QR flow: scanner, then confirmation.
        .sheet(isPresented: Binding(get: { model.scanning || model.pendingLink != nil },
                                    set: { if !$0 { model.cancelOnboarding() } })) {
            OnboardingSheet().environment(model)
        }
    }
}

/// A window with the privacy cover above every other window of the app
/// (sheets, alerts, confirmation dialogs) while it is not active or locked
/// (A11). It never becomes the key window and is dropped when the app is
/// active and unlocked again.
@MainActor
enum PrivacyCoverWindows {
    private static var windows: [UIWindow] = []

    /// Whether the cover windows are up (tests).
    static var isShown: Bool { !windows.isEmpty }

    static func update(covered: Bool, lock: AppLock) {
        if !covered {
            windows.forEach { $0.isHidden = true }
            windows = []
            return
        }
        guard windows.isEmpty else { return }
        for case let scene as UIWindowScene in UIApplication.shared.connectedScenes {
            let w = UIWindow(windowScene: scene)
            w.windowLevel = .alert + 1
            let host = UIHostingController(rootView: AppLockCover().environment(lock))
            host.view.backgroundColor = .clear
            w.rootViewController = host
            w.isHidden = false
            windows.append(w)
        }
    }
}
