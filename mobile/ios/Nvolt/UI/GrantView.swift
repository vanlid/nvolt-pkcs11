import SwiftUI

/// Grant: the repo's machines with their access to this environment (Go's
/// ListAccess), each with its machine code. Machines without access that can
/// be granted come first: a tap opens the approval (25.3): the record's code,
/// then Scan device QR (Grant only on a match) or Codes match (compared by
/// eye); "Approve by scan" scans first and looks the machine up. Granting
/// happens locally (Face ID the first time, to unlock the environment), so
/// several are granted in a row and published with one Push,
/// as on Android (user ruling 2026-12-06). Refused ones show why; granted ones
/// are greyed with their wrap scheme, plus an explicit "Re-wrap as v2" for a v1 wrap.
struct GrantView: View {
    @Environment(AppModel.self) private var model
    let ref: EnvRef
    /// Machines with access selected for revocation.
    @State private var revoking: Set<String> = []
    /// The confirm sheet is open; its switch picks rotation (on by default).
    @State private var confirming = false
    @State private var rotate = true

    var body: some View {
        let all = model.access[ref] ?? []
        let grantable = all.filter(\.canGrant)
        let refused = all.filter { !$0.canGrant && !$0.hasAccess }
        let granted = all.filter(\.hasAccess)
        let pending = all.filter { $0.memberStatus == "pending" }
        List {
            RotationPendingSection(ref: ref)
            if !pending.isEmpty {
                Section {
                    ForEach(pending) { m in
                        HStack {
                            MachineLabel(m: m)
                            Spacer()
                            Button("Vouch") { Task { await model.startVouch(ref, machineID: m.id) } }
                                .buttonStyle(.bordered)
                                .disabled(model.isBusy)
                                .accessibilityLabel("Vouch for \(m.id)")
                                .accessibilityIdentifier("vouchButton")
                        }
                    }
                } header: {
                    Text("Waiting for a vouch")
                } footer: {
                    Text("These machines joined before the vault switched to signed changes: they cannot sign until a "
                         + "member vouches for their signing key. Compare it with the device first.")
                }
            }
            Section {
                if grantable.isEmpty {
                    Text("No machine without access that can be granted.").foregroundStyle(.secondary)
                }
                ForEach(grantable) { m in
                    Button {
                        model.startApprove(ref, machineID: m.id)
                    } label: {
                        HStack {
                            MachineLabel(m: m)
                            Spacer()
                            Image(systemName: "plus.circle").foregroundStyle(.tint)
                        }
                    }
                    .foregroundStyle(.primary)
                    .disabled(model.isBusy)
                    .accessibilityLabel("Grant \(m.id)")
                    .accessibilityIdentifier("machine-\(m.id)")
                }
                if !grantable.isEmpty {
                    Button {
                        model.approveByScan(ref)
                    } label: {
                        Label("Approve by scan", systemImage: "qrcode.viewfinder")
                    }
                    .disabled(model.isBusy)
                    .accessibilityIdentifier("approveByScanButton")
                }
            } header: {
                Text("Can be granted")
            } footer: {
                Text("Tap a machine to grant it access to \(ref.title): compare its machine code with the device first. "
                     + "Face ID the first time; Push publishes the grants.")
            }
            if !refused.isEmpty {
                Section("Cannot be granted") {
                    ForEach(refused) { m in
                        VStack(alignment: .leading) {
                            MachineLabel(m: m)
                            // Signed vault: re-admission is CLI-only (25.4).
                            Text(m.memberStatus == "removed" ? VouchText.removedHint(m.id) : m.reason)
                                .font(.caption).foregroundStyle(.orange)
                                .accessibilityIdentifier("reason-\(m.id)")
                        }
                        .foregroundStyle(.secondary)
                    }
                }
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
                    Button("Revoke selected", role: .destructive) {
                        rotate = true // rotation is the default every time
                        confirming = true
                    }
                    .disabled(selectedHolders(granted).isEmpty || model.isBusy)
                    .accessibilityIdentifier("revokeButton")
                } footer: {
                    Text("Removes their access to \(ref.title) only; they stay in the repo. Unlocks with Face ID "
                        + "if needed, then pushes.")
                }
            }
        }
        .navigationTitle("Grant")
        .navigationBarTitleDisplayMode(.inline)
        .task { await model.loadAccess(ref) }
        .sheet(isPresented: Binding(get: { model.approval != nil || model.machineScanning || model.pendingVouch != nil },
                                    set: { if !$0 { model.cancelApprove(); model.cancelVouch() } })) {
            ApproveSheet().environment(model)
        }
        .sheet(isPresented: $confirming) {
            RevokeSheet(ids: selectedHolders(granted), env: ref.title, rotate: $rotate) {
                let ids = selectedHolders(granted)
                let rotating = rotate
                confirming = false
                revoking = []
                Task { await model.revoke(ref, machineIDs: ids, rotate: rotating) }
            }
        }
    }

    /// The selected machines that (still) have access, sorted.
    private func selectedHolders(_ granted: [AccessInfo]) -> [String] {
        granted.map(\.id).filter { revoking.contains($0) }.sorted()
    }
}

/// Confirms a revocation: the machines, a "Rotate the key (recommended)"
/// switch (on by default) and what each choice does; without rotation the
/// warning is shown in red. Revoke / Cancel are full-width, stacked.
private struct RevokeSheet: View {
    @Environment(\.dismiss) private var dismiss
    let ids: [String]
    let env: String
    @Binding var rotate: Bool
    let onRevoke: () -> Void
    /// Review 25.4 D-N4: one tap revokes; a second before the sheet closes does nothing.
    @State private var revoked = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Machines") {
                    ForEach(ids, id: \.self) { Text($0).font(.body.monospaced()) }
                }
                Section {
                    Toggle("Rotate the key (recommended)", isOn: $rotate)
                        .accessibilityIdentifier("rotateToggle")
                    Text(RevokeText.confirmation(ids: ids, env: env, rotate: rotate))
                        .foregroundStyle(rotate ? Color.primary : Color.red)
                        .accessibilityIdentifier("revokeExplanation")
                }
                Section {
                    VStack(spacing: 12) {
                        Button(role: .destructive) {
                            guard !revoked else { return }
                            revoked = true
                            onRevoke()
                        } label: {
                            Text("Revoke").frame(maxWidth: .infinity)
                        }
                        .disabled(revoked)
                        .buttonStyle(.borderedProminent)
                        .tint(.red)
                        .accessibilityIdentifier("revokeConfirmButton")
                        Button { dismiss() } label: {
                            Text("Cancel").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .accessibilityIdentifier("revokeCancelButton")
                    }
                    .listRowBackground(Color.clear)
                }
            }
            .navigationTitle("Revoke access?")
            .navigationBarTitleDisplayMode(.inline)
        }
        .presentationDetents([.medium, .large])
    }
}

/// What a revocation does, in plain words (revoke confirm sheet).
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
        if !m.tags.isEmpty { s += " \(formatTags(m.tags))" }
        if !m.hasAccess && !m.schemeLabel.isEmpty { s += " · \(m.schemeLabel)" }
        return s
    }

    var body: some View {
        VStack(alignment: .leading) {
            Text(m.id).font(.body.monospaced())
            Text(caption).font(.caption)
                .accessibilityIdentifier("machineInfo-\(m.id)")
            Text(m.code.isEmpty ? "no machine code (its keys do not decode)" : "code \(m.code)")
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .accessibilityIdentifier("machineCode-\(m.id)")
            if m.memberStatus == "not-member" {
                Text("not a member yet: granting vouches for it").font(.caption).foregroundStyle(.orange)
                    .accessibilityIdentifier("memberStatus-\(m.id)")
            }
        }
    }
}
