import SwiftUI

/// Start screen: the vault repos in the app, and adding one by GitHub URL.
struct ReposView: View {
    @Environment(AppModel.self) private var model
    @State private var url = ""

    var body: some View {
        List {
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
                Text((model.hasToken ? "Cloned with your GitHub token." :
                    "No GitHub token yet: set one in Settings for private repos.")
                    + " Scan QR reads the code from `pqvolt mobile link --repo <owner/repo>` on your computer.")
            }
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
    }
}
