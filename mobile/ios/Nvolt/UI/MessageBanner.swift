import SwiftUI

/// The message / error banner below every screen, with the way out for each
/// kind: Settings for token errors, Discard local changes + Retry for sync
/// conflicts, Re-join when the device key is gone, Push for local changes.
struct MessageBanner: View {
    @Environment(AppModel.self) private var model
    @State private var confirmDiscard = false

    var body: some View {
        VStack(spacing: 0) {
            if model.isBusy {
                ProgressView().padding(6).accessibilityIdentifier("busy")
            }
            if let m = model.message {
                card(m)
            }
        }
    }

    private func card(_ m: UIMessage) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top) {
                Image(systemName: icon(m.kind)).foregroundStyle(tint(m.kind))
                Text(m.text)
                    .font(.callout)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
                    .accessibilityIdentifier("messageText")
                Button {
                    model.message = nil
                } label: {
                    Image(systemName: "xmark")
                }
                .accessibilityLabel("Dismiss")
            }
            actions(m)
        }
        .padding(12)
        .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 12))
        .padding(.horizontal, 12)
        .padding(.bottom, 4)
        .confirmationDialog("Discard every local change not yet pushed and keep the remote version?",
                            isPresented: $confirmDiscard, titleVisibility: .visible) {
            if case .conflict(let repo) = m.kind {
                Button("Discard local changes", role: .destructive) {
                    Task { await model.discardLocal(repo) }
                }
            }
        }
    }

    @ViewBuilder
    private func actions(_ m: UIMessage) -> some View {
        switch m.kind {
        case .token:
            Button("Open Settings") { model.openSettings() }
                .buttonStyle(.borderedProminent)
                .accessibilityIdentifier("openSettingsButton")
        case .conflict:
            HStack {
                Button("Discard local changes", role: .destructive) { confirmDiscard = true }
                    .buttonStyle(.bordered)
                    .accessibilityIdentifier("discardLocalButton")
                if let retry = m.retry {
                    Button("Retry") { Task { await retry() } }
                        .buttonStyle(.borderedProminent)
                        .accessibilityIdentifier("retryButton")
                }
            }
        case .keyGone(let repo, _):
            Button("Re-join this \(model.device.noun)") { Task { await model.rejoin(repo) } }
                .buttonStyle(.borderedProminent)
                .accessibilityIdentifier("rejoinButton")
        case .pushHint(let repo):
            Button("Push now") { Task { await model.push(repo) } }
                .buttonStyle(.borderedProminent)
                .accessibilityIdentifier("pushNowButton")
        case .info, .error:
            EmptyView()
        }
    }

    private func icon(_ k: UIMessage.Kind) -> String {
        switch k {
        case .info, .pushHint: "info.circle"
        case .token: "key.slash"
        case .conflict: "arrow.triangle.branch"
        case .keyGone: "exclamationmark.lock"
        case .error: "exclamationmark.triangle"
        }
    }

    private func tint(_ k: UIMessage.Kind) -> Color {
        switch k {
        case .info, .pushHint: .accentColor
        default: .orange
        }
    }
}
