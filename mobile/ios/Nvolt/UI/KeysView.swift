import SwiftUI

/// The secret names (never values) of one environment, its lock state, and
/// the way to add a secret or grant another machine.
struct KeysView: View {
    @Environment(AppModel.self) private var model
    let ref: EnvRef
    @State private var filter = ""
    @State private var confirmRotate = false
    @State private var confirmCopy = false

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
                    if let problem = model.unverifiedProblem(ref, key: key) {
                        // Signed vault: a file that does not verify is listed, never opened.
                        UnverifiedKeyRow(key: key, problem: problem)
                    } else {
                        NavigationLink(key, value: Route.secret(ref, key: key))
                            .font(.body.monospaced())
                            .accessibilityIdentifier("key-\(key)")
                    }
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
            Section {
                NavigationLink(value: Route.importDotEnv(ref)) {
                    Label("Import .env", systemImage: "square.and.arrow.down")
                }
                .accessibilityIdentifier("importDotEnvLink")
                Button {
                    confirmCopy = true
                } label: {
                    Label("Copy as .env", systemImage: "doc.on.clipboard")
                }
                .disabled(all.isEmpty || model.isBusy)
                .accessibilityIdentifier("copyDotEnvButton")
                Button {
                    confirmRotate = true
                } label: {
                    Label("Rotate key", systemImage: "arrow.triangle.2.circlepath")
                }
                .disabled(model.isBusy)
                .accessibilityIdentifier("rotateKeyButton")
            } footer: {
                Text("Copy as .env puts every value on this \(model.device.noun)'s clipboard for "
                     + "\(Int(SecretPasteboard.seconds)) s. Rotate key re-encrypts every secret with a new key for the "
                     + "same machines and pushes.")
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
        .confirmationDialog(RotateText.confirmation(ref.title), isPresented: $confirmRotate, titleVisibility: .visible) {
            Button("Rotate and push", role: .destructive) { Task { await model.rotate(ref) } }
                .accessibilityIdentifier("rotateConfirmButton")
        }
        .confirmationDialog("Copy every value of \(ref.title) to the clipboard as plain text? Anything that can read "
                            + "the clipboard during the next \(Int(SecretPasteboard.seconds)) s can read them.",
                            isPresented: $confirmCopy, titleVisibility: .visible) {
            Button("Copy as .env") { Task { await model.copyDotEnv(ref) } }
                .accessibilityIdentifier("copyDotEnvConfirmButton")
        }
    }
}

/// A secret of a signed vault whose file does not verify: its name, the
/// "Unverified" badge and Go's reason. Not tappable: it cannot be revealed,
/// copied or edited.
struct UnverifiedKeyRow: View {
    let key: String
    let problem: String

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(key).font(.body.monospaced()).foregroundStyle(.secondary)
                    .accessibilityIdentifier("unverifiedKey-\(key)")
                Spacer()
                Text("Unverified")
                    .font(.caption.bold())
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Color.orange.opacity(0.2), in: Capsule())
                    .foregroundStyle(.orange)
                    .accessibilityIdentifier("unverifiedBadge")
            }
            Text(problem).font(.caption).foregroundStyle(.orange)
                .accessibilityIdentifier("unverifiedProblem-\(key)")
        }
    }
}

/// What Rotate key does, in plain words (the same on Android).
enum RotateText {
    static func confirmation(_ env: String) -> String {
        "Rotate the key of \(env)? Every secret is re-encrypted with a new key, wrapped for the same machines; "
            + "machines removed earlier cannot read anything afterwards. Pushed at once."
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
                        Text("The removed machines still know the current key until it is rotated.")
                            .font(.caption).foregroundStyle(.secondary)
                        Button("Rotate key now") { Task { await model.rotate(ref) } }
                            .buttonStyle(.bordered)
                            .disabled(model.isBusy)
                            .accessibilityIdentifier("rotateNowButton")
                    }
                } icon: {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                }
            }
        }
    }
}
