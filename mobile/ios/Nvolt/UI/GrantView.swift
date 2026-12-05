import SwiftUI

/// Grant: the repo's machines with their access to this environment (Go's
/// ListAccess). Machines without access that can be granted come first and
/// are the selectable ones; refused ones show why; granted ones are greyed
/// with their wrap scheme, plus an explicit "Re-wrap as v2" for a v1 wrap.
/// Grant and re-wrap need the environment unlocked (Face ID), then push.
struct GrantView: View {
    @Environment(AppModel.self) private var model
    let ref: EnvRef
    @State private var selected: String?
    /// Machines with access selected for revocation.
    @State private var revoking: Set<String> = []
    @State private var confirm: Bool?   // rotate?

    var body: some View {
        let all = model.access[ref] ?? []
        let grantable = all.filter(\.canGrant)
        let refused = all.filter { !$0.canGrant && !$0.hasAccess }
        let granted = all.filter(\.hasAccess)
        List {
            RotationPendingSection(ref: ref)
            Section("Can be granted") {
                if grantable.isEmpty {
                    Text("No machine without access that can be granted.").foregroundStyle(.secondary)
                }
                ForEach(grantable) { m in
                    Button {
                        selected = m.id
                    } label: {
                        HStack {
                            MachineLabel(m: m)
                            Spacer()
                            if selected == m.id { Image(systemName: "checkmark") }
                        }
                    }
                    .foregroundStyle(.primary)
                    .accessibilityIdentifier("machine-\(m.id)")
                }
            }
            if !refused.isEmpty {
                Section("Cannot be granted") {
                    ForEach(refused) { m in
                        VStack(alignment: .leading) {
                            MachineLabel(m: m)
                            Text(m.reason).font(.caption).foregroundStyle(.orange)
                                .accessibilityIdentifier("reason-\(m.id)")
                        }
                        .foregroundStyle(.secondary)
                    }
                }
            }
            Section {
                Button("Grant \(ref.title) and push") {
                    if let id = selected {
                        selected = nil
                        Task { await model.grant(ref, machineID: id) }
                    }
                }
                .disabled(selected == nil || model.isBusy || !grantable.contains { $0.id == selected })
                .accessibilityIdentifier("grantButton")
            } footer: {
                Text("Unlocks \(ref.title) with Face ID if needed, wraps its key for the machine, then pushes.")
            }
            if !granted.isEmpty {
                Section {
                    ForEach(granted) { m in
                        // Tap to select for revocation (several at once).
                        HStack {
                            VStack(alignment: .leading, spacing: 4) {
                                MachineLabel(m: m)
                                Text(m.accessLabel).font(.caption)
                                    .accessibilityIdentifier("access-\(m.id)")
                            }
                            .foregroundStyle(.secondary)
                            Spacer()
                            // Borderless: only this control is tappable, the row stays plain text.
                            Button {
                                if revoking.contains(m.id) { revoking.remove(m.id) } else { revoking.insert(m.id) }
                            } label: {
                                Image(systemName: revoking.contains(m.id) ? "checkmark.circle.fill" : "circle")
                                    .font(.title3)
                                    .foregroundStyle(revoking.contains(m.id) ? Color.red : Color.secondary)
                            }
                            .buttonStyle(.borderless)
                            .accessibilityLabel("Select \(m.id) for revocation")
                            .accessibilityValue(revoking.contains(m.id) ? "selected" : "not selected")
                            .accessibilityIdentifier("select-\(m.id)")
                        }
                        // Its own row: a button inside the row would make the whole row tappable.
                        if m.canRewrap {
                            Button("Re-wrap \(m.id) as v2 and push") { Task { await model.rewrap(ref, machineID: m.id) } }
                                .disabled(model.isBusy)
                                .accessibilityIdentifier("rewrap-\(m.id)")
                        }
                    }
                } header: {
                    Text("Already have access")
                } footer: {
                    Text("Tap the circles to select machines for revocation.")
                }
                Section {
                    Button("Revoke selected (rotate key)", role: .destructive) { confirm = true }
                        .disabled(selectedHolders(granted).isEmpty || model.isBusy)
                        .accessibilityIdentifier("revokeRotateButton")
                    Button("Revoke without rotating") { confirm = false }
                        .disabled(selectedHolders(granted).isEmpty || model.isBusy)
                        .accessibilityIdentifier("revokeNoRotateButton")
                } footer: {
                    Text("Removes their access to \(ref.title) only; they stay in the repo. Unlocks with Face ID "
                        + "if needed, then pushes.")
                }
            }
        }
        .navigationTitle("Grant")
        .navigationBarTitleDisplayMode(.inline)
        .task { await model.loadAccess(ref) }
        .alert(confirm == true ? "Revoke and rotate?" : "Revoke without rotating?",
               isPresented: Binding(get: { confirm != nil }, set: { if !$0 { confirm = nil } }),
               presenting: confirm) { rotate in
            Button(rotate ? "Revoke and rotate" : "Revoke without rotating", role: .destructive) {
                let ids = selectedHolders(granted)
                revoking = []
                Task { await model.revoke(ref, machineIDs: ids, rotate: rotate) }
            }
            Button("Cancel", role: .cancel) {}
        } message: { rotate in
            Text(RevokeText.confirmation(ids: selectedHolders(granted), env: ref.title, rotate: rotate))
        }
    }

    /// The selected machines that (still) have access, sorted.
    private func selectedHolders(_ granted: [AccessInfo]) -> [String] {
        granted.map(\.id).filter { revoking.contains($0) }.sorted()
    }
}

/// What a revocation does, in plain words (confirmation alert).
enum RevokeText {
    static func confirmation(ids: [String], env: String, rotate: Bool) -> String {
        let who = ids.joined(separator: ", ")
        if rotate {
            return "\(who) will lose access to \(env). Its key is rotated: every secret is re-encrypted with a new key "
                + "that only the remaining machines get, so the removed machines cannot read anything afterwards."
        }
        return "\(who) will lose access to \(env), but its key is NOT rotated: the removed machines still know the "
            + "old key until you rotate, so a copy of the vault they kept stays readable to them. "
            + "\"Rotation pending\" is shown until then."
    }
}

private struct MachineLabel: View {
    let m: AccessInfo

    /// "laptop · p256 + ML-KEM · p256-ecdh": the classical scheme a grant
    /// would use. Machines with access show it in their access label instead.
    private var caption: String {
        var s = "\(m.hostname) · \(m.keyType)\(m.hasPQ ? " + ML-KEM" : "")"
        if !m.hasAccess && !m.schemeLabel.isEmpty { s += " · \(m.schemeLabel)" }
        return s
    }

    var body: some View {
        VStack(alignment: .leading) {
            Text(m.id).font(.body.monospaced())
            Text(caption).font(.caption)
                .accessibilityIdentifier("machineInfo-\(m.id)")
        }
    }
}
