import SwiftUI

/// Join: a fresh Secure Enclave key + sealed ML-KEM seed for this repo, the
/// machine file pushed, then "ask another machine to grant <id>".
struct JoinView: View {
    @Environment(AppModel.self) private var model
    let repo: String
    /// The machine name; prefilled from the repo's machines until edited.
    @State private var name = ""
    @State private var edited = false

    var body: some View {
        List {
            if let id = model.justJoined[repo] ?? joinedID {
                Section("This \(model.device.noun)'s machine ID") {
                    Text(id)
                        .font(.title3.monospaced().bold())
                        .textSelection(.enabled)
                        .accessibilityIdentifier("joinMachineID")
                }
                Section("Next step") {
                    Text("Ask another machine to grant \(id) access to an environment:")
                        .accessibilityIdentifier("grantHint")
                    Text(grantCommand(id))
                        .font(.callout.monospaced())
                        .textSelection(.enabled)
                        .accessibilityIdentifier("grantCommand")
                    Text("Then Sync here and open the environment.").foregroundStyle(.secondary)
                }
            } else {
                Section {
                    TextField("Machine name", text: Binding(get: { name }, set: { name = $0; edited = true }))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.body.monospaced())
                        .accessibilityIdentifier("machineNameField")
                    if let problem = nameError {
                        Text(problem)
                            .font(.caption)
                            .foregroundStyle(.red)
                            .accessibilityIdentifier("machineNameError")
                    }
                } header: {
                    Text("Machine name")
                } footer: {
                    Text("The machine ID becomes this name plus 7 characters of the new key's fingerprint, "
                        + "e.g. \(previewName)-AbC12x9.")
                }
                Section {
                    Text("Joining creates a key for this repo in this \(model.device.noun)'s Secure Enclave (protected by Face ID) "
                        + "and publishes only its public part as a machine file. No secret leaves the \(model.device.noun).")
                    Button("Join") { Task { await model.join(repo, name: name) } }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.isBusy || nameError != nil)
                        .accessibilityIdentifier("confirmJoinButton")
                }
            }
        }
        .navigationTitle("Join")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear(perform: prefill)
        .onChange(of: model.machines[repo]) { prefill() }
    }

    /// Go's suggestion, until the user edits the field.
    private func prefill() {
        if !edited { name = model.suggestedMachineName(repo) }
    }

    private var nameError: String? { MachineNaming.validationError(name) }

    private var previewName: String {
        let n = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return n.isEmpty ? "<name>" : n
    }

    private var joinedID: String? {
        if case .joined(let id) = model.joinStatus(repo) { return id }
        return nil
    }

    private func grantCommand(_ id: String) -> String {
        let org = model.repos.first { $0.id == repo }?.kind != "project"
        return "pqvolt machine grant \(id) " + (org ? "-p <project> " : "") + "-e <environment>"
    }
}
