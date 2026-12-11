import SwiftUI

/// One repo: this device's join status, Sync / Push, and its projects.
/// Opening it syncs (a failed sync still shows the local clone).
struct RepoView: View {
    @Environment(AppModel.self) private var model
    let repo: String
    @State private var confirmRejoin = false
    @State private var newProject = false
    @State private var confirmForget = false
    @State private var confirmRemove = false

    var body: some View {
        List {
            Section("This \(model.device.noun)") { joinSection }
            // Only a vault ID that no longer matches takes a row (Forget trust).
            if model.vaultStatuses[repo] == nil, model.vaultStatusErrors[repo] != nil {
                Section { vaultLine }
            }
            Section {
                HStack {
                    Button("Sync") { Task { await model.sync(repo) } }
                        .accessibilityIdentifier("syncButton")
                    Spacer()
                    Button("Push") { Task { await model.push(repo) } }
                        .accessibilityIdentifier("pushButton")
                }
                .buttonStyle(.bordered)
                .disabled(model.isBusy)
            } footer: {
                Text("Edits, deletes and grants stay on this \(model.device.noun) until you Push.")
            }
            if model.canShowQR(repo) {
                Section {
                    NavigationLink(value: Route.repoQR(repo)) {
                        Label("Show QR", systemImage: "qrcode")
                    }
                    .accessibilityIdentifier("showQRButton")
                } footer: {
                    Text("Add this repo on another device by scanning (the same code as `pqvolt mobile link`).")
                }
            }
            Section("Projects") {
                let projects = model.projects[repo] ?? []
                if projects.isEmpty {
                    Text("No projects yet.").foregroundStyle(.secondary)
                }
                ForEach(projects, id: \.self) { p in
                    NavigationLink(p.isEmpty ? "(project vault)" : p, value: Route.envs(repo: repo, project: p))
                        .accessibilityIdentifier("project-\(p)")
                }
                // Org vaults only: a project vault has exactly one (unnamed) project.
                if model.repos.first(where: { $0.id == repo })?.kind != "project", case .joined = model.joinStatus(repo) {
                    Button {
                        newProject = true
                    } label: {
                        Label("New project", systemImage: "plus.circle")
                    }
                    .disabled(model.isBusy)
                    .accessibilityIdentifier("newProjectButton")
                }
            }
            Section {
                Button("Remove repo", role: .destructive) { confirmRemove = true }
                    .disabled(model.isBusy)
                    .accessibilityIdentifier("removeRepoButton")
            } footer: {
                Text("Forgets the repo on this \(model.device.noun) only; nothing is pushed.")
            }
        }
        .navigationTitle(repo)
        .navigationBarTitleDisplayMode(.inline)
        // The vault line sits under the title: the list keeps its 25.3 layout.
        .toolbar {
            ToolbarItem(placement: .principal) {
                VStack(spacing: 0) {
                    Text(repo).font(.headline).lineLimit(1)
                    if model.vaultStatuses[repo] != nil { vaultLine }
                }
            }
        }
        .task { await model.openRepo(repo) }
        .sheet(isPresented: $newProject) {
            NewEnvironmentSheet(repo: repo, project: nil).environment(model)
        }
        .confirmationDialog(RemoveRepoText.confirmation(repo, noun: model.device.noun,
                                                        machineID: model.identities[repo]?.machineID),
                            isPresented: $confirmRemove, titleVisibility: .visible) {
            Button("Remove", role: .destructive) { Task { await model.removeRepo(repo) } }
                .accessibilityIdentifier("removeRepoConfirmButton")
        }
    }

    /// "Signed vault <SHORT>" (tap: the trust sheet, read-only once trusted)
    /// or "Unsigned vault"; a vault ID that no longer matches offers Forget trust.
    @ViewBuilder
    private var vaultLine: some View {
        if let status = model.vaultStatuses[repo] {
            if status.signed {
                Button {
                    Task { await model.reviewVaultID(repo) }
                } label: {
                    Label("Signed vault \(status.short)" + (status.pinned ? "" : " (not trusted yet)"),
                          systemImage: status.pinned ? "checkmark.shield" : "shield")
                        .font(.caption.monospaced())
                        .foregroundStyle(status.pinned ? Color.accentColor : Color.orange)
                        .lineLimit(1)
                }
                .accessibilityIdentifier("vaultLine")
            } else {
                Text("Unsigned vault").font(.caption).foregroundStyle(.secondary).accessibilityIdentifier("vaultLine")
            }
        } else if let problem = model.vaultStatusErrors[repo] {
            VStack(alignment: .leading, spacing: 6) {
                Text(problem).font(.caption).foregroundStyle(.orange).accessibilityIdentifier("vaultLine")
                if problem.contains("vault ID mismatch") {
                    Button("Forget trust for this vault", role: .destructive) { confirmForget = true }
                        .accessibilityIdentifier("forgetTrustButton")
                        .confirmationDialog(ForgetTrustText.confirmation, isPresented: $confirmForget,
                                            titleVisibility: .visible) {
                            Button("Forget trust", role: .destructive) { Task { await model.forgetTrust(repo) } }
                                .accessibilityIdentifier("forgetTrustConfirmButton")
                        }
                }
            }
        }
    }

    @ViewBuilder
    private var joinSection: some View {
        switch model.joinStatus(repo) {
        case .unknown:
            Text("Checking…").foregroundStyle(.secondary)
        case .notJoined:
            Text("Not joined: this \(model.device.noun) has no identity in this repo yet.")
            NavigationLink("Join this \(model.device.noun)", value: Route.join(repo))
                .accessibilityIdentifier("joinButton")
        case .joined(let id):
            Text("Joined as \(id)").textSelection(.enabled).accessibilityIdentifier("joinedAs")
            NavigationLink("Show grant instructions", value: Route.join(repo))
            NavigationLink(value: Route.machineQR(repo)) {
                Label("This \(model.device.noun)'s code", systemImage: "qrcode")
            }
            .accessibilityIdentifier("machineQRButton")
            NavigationLink(value: Route.machines(repo)) {
                Label("Machines", systemImage: "desktopcomputer")
            }
            .accessibilityIdentifier("machinesButton")
        case .missingRemote(let id):
            Text("\(id) is no longer in this repo (it was removed on another machine). Join again to get a new identity.")
            Button("Re-join this \(model.device.noun)", role: .destructive) { confirmRejoin = true }
                .accessibilityIdentifier("rejoinButton")
                .confirmationDialog("Delete this \(model.device.noun)'s key for \(id) (Secure Enclave key and sealed seed) and join again "
                                    + "with a new identity?", isPresented: $confirmRejoin, titleVisibility: .visible) {
                    Button("Delete key and re-join", role: .destructive) { Task { await model.rejoin(repo) } }
                }
        }
    }
}

/// Remove repo's confirmation (V15): what goes and what stays.
enum RemoveRepoText {
    static func confirmation(_ repo: String, noun: String, machineID: String?) -> String {
        "Remove \(repo) from this \(noun)? This \(noun) forgets the repo: its copy, the vault ID it confirmed, and "
            + "this \(noun)'s keys for it. Changes not pushed yet are lost. Nothing is pushed."
            + (machineID.map { " This \(noun)'s machine record (\($0)) stays in the vault: remove it on a computer with "
                + "pqvolt machine rm \($0)." } ?? "")
            + " Adding the repo again starts over: confirm the vault, Join, and get granted again."
    }
}
