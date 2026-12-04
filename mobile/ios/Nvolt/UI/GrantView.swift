import SwiftUI

/// Grant: pick a machine of the repo and give it this environment (needs the
/// environment unlocked: Face ID), then push.
struct GrantView: View {
    @Environment(AppModel.self) private var model
    let ref: EnvRef
    @State private var selected: String?

    var body: some View {
        let own = model.identities[ref.repo]?.machineID
        let machines = (model.machines[ref.repo] ?? []).filter { $0.id != own }
        List {
            Section("Machines in \(ref.repo)") {
                if machines.isEmpty {
                    Text("No other machines.").foregroundStyle(.secondary)
                }
                ForEach(machines) { m in
                    Button {
                        selected = m.id
                    } label: {
                        HStack {
                            VStack(alignment: .leading) {
                                Text(m.id).font(.body.monospaced())
                                Text("\(m.hostname) · \(m.keyType)\(m.hasPQ ? " + ML-KEM" : "")")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if selected == m.id { Image(systemName: "checkmark") }
                        }
                    }
                    .foregroundStyle(.primary)
                    .accessibilityIdentifier("machine-\(m.id)")
                }
            }
            Section {
                Button("Grant \(ref.title) and push") {
                    if let id = selected { Task { await model.grant(ref, machineID: id) } }
                }
                .disabled(selected == nil || model.isBusy)
                .accessibilityIdentifier("grantButton")
            } footer: {
                Text("Unlocks \(ref.title) with Face ID if needed, wraps its key for the machine, then pushes.")
            }
        }
        .navigationTitle("Grant")
        .navigationBarTitleDisplayMode(.inline)
        .task { await model.loadMachines(ref.repo) }
    }
}
