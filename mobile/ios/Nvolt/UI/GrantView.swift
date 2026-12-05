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

    var body: some View {
        let all = model.access[ref] ?? []
        let grantable = all.filter(\.canGrant)
        let refused = all.filter { !$0.canGrant && !$0.hasAccess }
        let granted = all.filter(\.hasAccess)
        List {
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
                Section("Already have access") {
                    ForEach(granted) { m in
                        VStack(alignment: .leading, spacing: 4) {
                            MachineLabel(m: m)
                            Text(m.accessLabel).font(.caption)
                                .accessibilityIdentifier("access-\(m.id)")
                        }
                        .foregroundStyle(.secondary)
                        // Its own row: a button inside the row would make the whole row tappable.
                        if m.canRewrap {
                            Button("Re-wrap \(m.id) as v2 and push") { Task { await model.rewrap(ref, machineID: m.id) } }
                                .disabled(model.isBusy)
                                .accessibilityIdentifier("rewrap-\(m.id)")
                        }
                    }
                }
            }
        }
        .navigationTitle("Grant")
        .navigationBarTitleDisplayMode(.inline)
        .task { await model.loadAccess(ref) }
    }
}

private struct MachineLabel: View {
    let m: AccessInfo

    var body: some View {
        VStack(alignment: .leading) {
            Text(m.id).font(.body.monospaced())
            Text("\(m.hostname) · \(m.keyType)\(m.hasPQ ? " + ML-KEM" : "")").font(.caption)
        }
    }
}
