import SwiftUI

/// Sync (always) and Push (only while local changes wait) in the navigation
/// bar of every screen below the repo screen, so they need no trip back to it.
/// Same model actions as the repo screen's buttons: same messages in the
/// banner, disabled while busy, Sync needs no Face ID.
struct RepoActionsToolbar: ViewModifier {
    @Environment(AppModel.self) private var model
    let repo: String

    func body(content: Content) -> some View {
        let hint = model.unpushedHint(repo)
        content
            .toolbar {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    if hint != nil {
                        Button { Task { await model.push(repo) } } label: {
                            Label("Push", systemImage: "arrow.up.circle")
                        }
                        .accessibilityValue(hint ?? "")
                        .accessibilityIdentifier("headerPushButton")
                        .disabled(model.isBusy)
                    }
                    Button { Task { await model.sync(repo) } } label: {
                        Label("Sync", systemImage: "arrow.triangle.2.circlepath")
                    }
                    .accessibilityIdentifier("headerSyncButton")
                    .disabled(model.isBusy)
                }
            }
            .modifier(UnpushedSubtitle(hint: hint))
    }
}

/// "1 local change(s) not pushed" under the title where the system has a
/// navigation subtitle (iOS 26); older systems show it as the Push button's
/// accessibility value only. The branch depends on the OS only, never on the
/// hint: a hint-dependent branch would rebuild the screen (its @State and
/// .task) whenever a change appears or is pushed.
private struct UnpushedSubtitle: ViewModifier {
    let hint: String?

    func body(content: Content) -> some View {
        if #available(iOS 26.0, *) {
            content.navigationSubtitle(hint ?? "")
        } else {
            content
        }
    }
}

extension View {
    /// See `RepoActionsToolbar`.
    func repoActionsToolbar(_ repo: String) -> some View {
        modifier(RepoActionsToolbar(repo: repo))
    }
}
