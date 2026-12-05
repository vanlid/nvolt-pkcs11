import SwiftUI

/// The secret names (never values) of one environment, its lock state, and
/// the way to add a secret or grant another machine.
struct KeysView: View {
    @Environment(AppModel.self) private var model
    let ref: EnvRef
    @State private var filter = ""

    var body: some View {
        let all = model.keys[ref] ?? []
        let shown = filter.isEmpty ? all : all.filter { $0.localizedCaseInsensitiveContains(filter) }
        List {
            RotationPendingSection(ref: ref)
            Section {
                LockRow(ref: ref)
            }
            Section("Keys (\(all.count))") {
                if all.isEmpty {
                    Text("No secrets.").foregroundStyle(.secondary)
                }
                // List is lazy: hundreds of keys stay responsive (Review Focus 4).
                ForEach(shown, id: \.self) { key in
                    NavigationLink(key, value: Route.secret(ref, key: key))
                        .font(.body.monospaced())
                        .accessibilityIdentifier("key-\(key)")
                }
            }
            Section {
                // Visible in the content (like Android), not only the toolbar "+".
                NavigationLink(value: Route.secret(ref, key: nil)) {
                    Label("Add secret", systemImage: "plus.circle")
                }
                .accessibilityIdentifier("addSecretListButton")
                NavigationLink("Grant another machine…", value: Route.grant(ref))
                    .accessibilityIdentifier("grantLink")
            }
        }
        .searchable(text: $filter, prompt: "Filter keys")
        .navigationTitle(ref.title)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                NavigationLink(value: Route.secret(ref, key: nil)) {
                    Image(systemName: "plus")
                }
                .accessibilityLabel("Add secret")
                .accessibilityIdentifier("addSecretButton")
            }
        }
        .task { await model.loadKeys(ref) }
    }
}

/// "Locked" / "Unlocked" with Unlock (Face ID) or Lock.
struct LockRow: View {
    @Environment(AppModel.self) private var model
    let ref: EnvRef

    var body: some View {
        let open = model.isUnlocked(ref)
        HStack {
            Image(systemName: open ? "lock.open" : "lock")
            Text(open ? "Unlocked" : "Locked").accessibilityIdentifier("lockState")
            Spacer()
            if open {
                Button("Lock") { model.lock() }
                    .accessibilityIdentifier("lockButton")
            } else {
                Button("Unlock") { Task { await model.unlock(ref) } }
                    .disabled(model.isBusy)
                    .accessibilityIdentifier("unlockButton")
            }
        }
        .buttonStyle(.bordered)
    }
}

/// "Rotation pending: <ids>" while machines were revoked without rotating
/// (pkg/mobile RotationPending). Shown on the key list and the access screen.
struct RotationPendingSection: View {
    @Environment(AppModel.self) private var model
    let ref: EnvRef

    var body: some View {
        if let text = model.rotationPending[ref]?.bannerText {
            Section {
                Label {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(text).accessibilityIdentifier("rotationPending")
                        Text("The removed machines still know the current key. Rotate it with "
                            + "`pqvolt rotate` on a computer, or revoke with rotation here.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                } icon: {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                }
            }
        }
    }
}
