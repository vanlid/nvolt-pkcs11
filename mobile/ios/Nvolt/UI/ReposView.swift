import SwiftUI

/// Start screen: the vault repos in the app, and adding one by https URL
/// (GitHub, or another git host: that host's token is asked for once).
struct ReposView: View {
    @Environment(AppModel.self) private var model
    @State private var url = ""
    @State private var hostUser = ""
    @State private var hostToken = ""

    var body: some View {
        List {
            if let pending = model.pendingHost {
                hostTokenSection(pending)
            }
            Section("Vault repos") {
                if model.repos.isEmpty {
                    Text("No repo yet. Add your vault repo below.").foregroundStyle(.secondary)
                }
                ForEach(model.repos) { repo in
                    NavigationLink(value: Route.repo(repo.id)) {
                        VStack(alignment: .leading) {
                            Text(repo.id)
                            Text("\(repo.kind == "project" ? "project vault" : "org vault") · \(repo.url)")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .accessibilityIdentifier("repo-\(repo.id)")
                }
            }
            Section {
                TextField("https://github.com/owner/repo", text: $url)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .accessibilityIdentifier("repoURLField")
                Button("Add repo") {
                    let u = url
                    Task {
                        await model.addRepo(u)
                        if model.message == nil { url = "" }
                    }
                }
                .disabled(url.trimmingCharacters(in: .whitespaces).isEmpty || model.isBusy)
                .accessibilityIdentifier("addRepoButton")
                Button {
                    model.startScan()
                } label: {
                    Label("Scan QR", systemImage: "qrcode.viewfinder")
                }
                .disabled(model.isBusy)
                .accessibilityIdentifier("scanQRButton")
            } header: {
                Text("Add repo")
            } footer: {
                Text((model.hasToken ? "GitHub repos are cloned with your GitHub token." :
                    "No GitHub token yet: set one in Settings for private repos.")
                    + " Other git hosts (GitLab, Gitea, Bitbucket, self-hosted): paste the https URL; "
                    + "the app asks for that host's token once."
                    + " Scan QR reads the code from `pqvolt mobile link --repo <owner/repo>` on your computer.")
            }
        }
        .onChange(of: model.privacyEpoch) { hostToken = "" }
        // A token typed for one host must never be offered under another:
        // the Add field stays usable while the token question is shown, so a
        // second URL replaces pendingHost and drops the drafts.
        .onChange(of: model.pendingHost) {
            hostToken = ""
            hostUser = ""
        }
        .navigationTitle(Brand.name)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                NavigationLink(value: Route.settings) {
                    Image(systemName: "gearshape")
                }
                .accessibilityLabel("Settings")
                .accessibilityIdentifier("settingsButton")
            }
        }
        .task { await model.loadRepos() }
        .refreshable { await model.loadRepos() }
        .sheet(isPresented: Binding(get: { model.pendingTrust != nil },
                                    set: { if !$0 { model.cancelTrust() } })) {
            if let t = model.pendingTrust {
                VaultTrustSheet(trust: t,
                                onTrust: { Task { await model.trustVault() } },
                                onCancel: { model.cancelTrust() },
                                onForget: { Task { await model.forgetTrust(t.repo) } })
            }
        }
    }

    /// A repo URL on a git host without a stored token: the host is shown
    /// and its token asked for once. Nothing is stored or cloned before a
    /// button is pressed.
    @ViewBuilder
    private func hostTokenSection(_ info: RepoURLInfo) -> some View {
        Section {
            Text("\(info.url) is on \(info.host), not GitHub. The token is sent only to https://\(info.host), "
                + "never to GitHub or another host. Use a token with read/write access to the vault repo only. "
                + "No token: public repos only.")
                .font(.callout)
            TextField("User name (default \(info.username))", text: $hostUser)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled(true)
                .accessibilityIdentifier("hostUserField")
            SecureField("Token for \(info.host)", text: $hostToken)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled(true)
                .keyboardType(.asciiCapable)
                .textContentType(nil)
                .privacySensitive()
                .accessibilityIdentifier("hostTokenField")
            Button("Save token and add") {
                let (u, t) = (hostUser, hostToken)
                hostToken = ""
                hostUser = ""
                Task {
                    await model.saveHostTokenAndAdd(username: u, token: t)
                    if model.message?.kind == .info { url = "" }
                }
            }
            .disabled(hostToken.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || model.isBusy)
            .accessibilityIdentifier("saveHostTokenButton")
            Button("Add without token") {
                hostToken = ""
                Task {
                    await model.addPendingWithoutToken()
                    if model.message == nil { url = "" }
                }
            }
            .disabled(model.isBusy)
            .accessibilityIdentifier("addWithoutTokenButton")
            Button("Cancel", role: .cancel) {
                hostToken = ""
                model.cancelHostToken()
            }
            .accessibilityIdentifier("cancelHostTokenButton")
        } header: {
            Text("Token for \(info.host)")
        }
    }
}
