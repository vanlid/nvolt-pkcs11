import SwiftUI

/// Join: a fresh Secure Enclave key + sealed ML-KEM seed for this repo, the
/// machine file pushed, then "ask another machine to grant <id>".
struct JoinView: View {
    @Environment(AppModel.self) private var model
    let repo: String

    var body: some View {
        List {
            if let id = model.justJoined[repo] ?? joinedID {
                Section("This iPhone's machine ID") {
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
                    Text("Joining creates a key for this repo in this iPhone's Secure Enclave (protected by Face ID) "
                        + "and publishes only its public part as a machine file. No secret leaves the iPhone.")
                    Button("Join") { Task { await model.join(repo) } }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.isBusy)
                        .accessibilityIdentifier("confirmJoinButton")
                }
            }
        }
        .navigationTitle("Join")
        .navigationBarTitleDisplayMode(.inline)
    }

    private var joinedID: String? {
        if case .joined(let id) = model.joinStatus(repo) { return id }
        return nil
    }

    private func grantCommand(_ id: String) -> String {
        let org = model.repos.first { $0.id == repo }?.kind != "project"
        return "nvolt machine grant \(id) " + (org ? "-p <project> " : "") + "-e <environment>"
    }
}
