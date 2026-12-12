import SwiftUI

/// The GitHub token: paste, replace, remove. Stored in the Keychain on this
/// iPhone only; changing it recreates the vault client.
struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var token = ""

    var body: some View {
        Form {
            Section {
                // Masked (secure entry: no suggestions, no learning); no
                // AutoFill content type, so no "save password" prompt is asked
                // for. scripts/check-secret-fields.sh checks these stay.
                SecureField("github_pat_…", text: $token)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled(true)
                    .keyboardType(.asciiCapable)
                    .textContentType(nil)
                    .privacySensitive()
                    .accessibilityIdentifier("tokenField")
                Button(model.hasToken ? "Replace token" : "Save token") {
                    let t = token
                    Task {
                        await model.saveToken(t)
                        token = ""
                    }
                }
                .disabled(token.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || model.isBusy)
                .accessibilityIdentifier("saveTokenButton")
                if model.hasToken {
                    Button("Remove token", role: .destructive) { Task { await model.saveToken("") } }
                        .accessibilityIdentifier("removeTokenButton")
                }
            } header: {
                Text("GitHub token")
            } footer: {
                Text((model.hasToken ? "A token is stored on this \(model.device.noun). " : "No token stored. ")
                    + "Use a fine-grained token limited to your vault repos with Repository permissions → "
                    + "Contents: Read and write, nothing else. It is sent only to github.com.")
                    .accessibilityIdentifier("tokenStatus")
            }
            Section {
                if model.hostTokens.isEmpty {
                    Text("No tokens for other git hosts. Adding a repo on another host asks for its token.")
                        .foregroundStyle(.secondary)
                }
                ForEach(model.hostTokens) { entry in
                    HStack {
                        VStack(alignment: .leading) {
                            Text(entry.host)
                            Text("user \(entry.username)").font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Remove", role: .destructive) { Task { await model.removeHostToken(entry.host) } }
                            .disabled(model.isBusy)
                            .accessibilityIdentifier("removeHostToken-\(entry.host)")
                    }
                }
            } header: {
                Text("Other git hosts")
            } footer: {
                Text("Each token is sent only to its own host over https. Removing a token keeps the repos "
                    + "(public repos still sync).")
            }
            Section {
                Button {
                    model.startScan()
                } label: {
                    Label("Scan QR", systemImage: "qrcode.viewfinder")
                }
                .disabled(model.isBusy)
                .accessibilityIdentifier("scanQRSettingsButton")
            } header: {
                Text("Add from QR code")
            } footer: {
                Text("Reads the code from `pqvolt mobile link --repo <owner/repo> [--with-token]`. "
                    + "You confirm the repo, and whether a token is stored, before anything is saved.")
            }
            AppLockSection()
            Section("About") {
                Text(verbatim: About.attribution)
                    .accessibilityIdentifier("aboutAttribution")
                Link(destination: About.repoURL) {
                    Label("github.com/pqvolt/pqvolt (issues go here)", systemImage: "link")
                }
                .accessibilityIdentifier("aboutRepoLink")
                NavigationLink("License", value: Route.license)
                    .accessibilityIdentifier("licenseLink")
                LabeledContent("Version", value: Self.version)
            }
            UpdateSection()
        }
        .navigationTitle("Settings")
        .onChange(of: model.privacyEpoch) { token = "" }
    }

    static var version: String {
        let info = Bundle.main.infoDictionary ?? [:]
        let short = info["CFBundleShortVersionString"] as? String ?? "?"
        let build = info["CFBundleVersion"] as? String ?? "?"
        return "\(short) (\(build))"
    }
}

/// Settings > Lock app with Face ID (rc1 A11): off by default; turning it on
/// asks once first.
struct AppLockSection: View {
    @Environment(AppLock.self) private var appLock

    var body: some View {
        Section {
            Toggle(AppLockText.toggle, isOn: Binding(get: { appLock.enabled },
                                                     set: { on in Task { await appLock.setEnabled(on) } }))
                .disabled(appLock.prompting)
                .accessibilityIdentifier("appLockToggle")
            if let msg = appLock.settingMessage {
                Text(msg).foregroundStyle(.red).accessibilityIdentifier("appLockMessage")
            }
        } header: {
            Text("App lock")
        } footer: {
            Text(AppLockText.footer)
        }
    }
}
