import Synchronization

/// Whether one of pqvolt's own Face ID prompts is up (review 25.4 N8).
///
/// The prompt makes the scene `.inactive`. `AppModel.scenePhaseChanged`
/// still locks the other environments then, but keeps typed drafts (no
/// privacy-epoch bump): the user did not leave the app. `.background`
/// always drops them.
public enum BiometricPrompt {
    private static let depth = Mutex(0)

    /// True while `showing` runs (on any thread).
    public static var isShowing: Bool { depth.withLock { $0 > 0 } }

    /// Runs `body` (the prompt) and marks it as showing meanwhile.
    public static func showing<T, E: Error>(
        isolation: isolated (any Actor)? = #isolation,
        _ body: () async throws(E) -> sending T
    ) async throws(E) -> sending T {
        depth.withLock { $0 += 1 }
        defer { depth.withLock { $0 -= 1 } }
        return try await body()
    }
}
