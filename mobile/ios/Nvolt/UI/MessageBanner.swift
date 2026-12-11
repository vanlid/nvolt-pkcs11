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
        .sheet(isPresented: Binding(get: { model.pendingRewrite != nil },
                                    set: { if !$0 { model.cancelRewrite() } })) {
            if let p = model.pendingRewrite {
                RewriteSheet(repo: p.repo, info: p.info,
                             onAccept: { Task { await model.acceptRewrite() } },
                             onCancel: { model.cancelRewrite() })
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
        case .rewritten(let repo):
            Button("Review rewrite") { Task { await model.reviewRewrite(repo) } }
                .buttonStyle(.borderedProminent)
                .accessibilityIdentifier("reviewRewriteButton")
        case .keyGone(let repo, _):
            Button("Re-join this \(model.device.noun)") { Task { await model.rejoin(repo) } }
                .buttonStyle(.borderedProminent)
                .accessibilityIdentifier("rejoinButton")
        case .pushHint(let repo):
            Button("Push now") { Task { await model.push(repo) } }
                .buttonStyle(.borderedProminent)
                .accessibilityIdentifier("pushNowButton")
        case .notTrusted(let repo):
            Button("Review vault ID") { Task { await model.reviewVaultID(repo) } }
                .buttonStyle(.borderedProminent)
                .accessibilityIdentifier("reviewVaultIDButton")
        case .info, .error, .unverified:
            EmptyView()
        }
    }

    private func icon(_ k: UIMessage.Kind) -> String {
        switch k {
        case .info, .pushHint: "info.circle"
        case .token: "key.slash"
        case .conflict: "arrow.triangle.branch"
        case .rewritten: "clock.arrow.circlepath"
        case .keyGone: "exclamationmark.lock"
        case .notTrusted: "checkmark.shield"
        case .unverified: "exclamationmark.shield"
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

/// Reviews a rewritten remote history: the branch, the commits that
/// disappeared and what accepting discards. Accept / Cancel are full-width, stacked.
private struct RewriteSheet: View {
    /// Review 25.4 D-N2: accepting discards local changes of this repo: name it.
    let repo: String
    let info: RewriteInfo
    let onAccept: () -> Void
    let onCancel: () -> Void

    var body: some View {
        NavigationStack {
            Form {
                Section("Repo") {
                    Text(repo).font(.body.monospaced()).accessibilityIdentifier("rewriteRepo")
                }
                Section("Branch") {
                    Text(info.branch).font(.body.monospaced())
                }
                Section("Commits no longer on the remote") {
                    if info.dropped.isEmpty {
                        Text("None").foregroundStyle(.secondary)
                    } else {
                        ForEach(info.dropped, id: \.self) { Text($0).font(.callout.monospaced()) }
                    }
                }
                if let discard = info.discardText {
                    Section {
                        Text(discard).foregroundStyle(.red).accessibilityIdentifier("rewriteDiscardText")
                    }
                }
                Section {
                    VStack(spacing: 12) {
                        Button(role: .destructive, action: onAccept) {
                            Text("Accept rewritten history").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.red)
                        .accessibilityIdentifier("acceptRewriteButton")
                        Button(action: onCancel) {
                            Text("Cancel").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .accessibilityIdentifier("cancelRewriteButton")
                    }
                    .listRowBackground(Color.clear)
                }
            }
            .navigationTitle("Review rewrite")
            .navigationBarTitleDisplayMode(.inline)
        }
        .presentationDetents([.medium, .large])
    }
}
