import SwiftUI

/// Settings > Updates: Check for updates and the channel setting. iOS checks only: an update is
/// installed by reinstalling the IPA with Sideloadly.
struct UpdateSection: View {
    @Environment(UpdateModel.self) private var updates

    var body: some View {
        @Bindable var updates = updates
        Section {
            if updates.isDev {
                Text(UpdateText.devChannel).foregroundStyle(.secondary)
                Text(UpdateText.devNoCheck).foregroundStyle(.secondary)
            } else {
                Toggle(UpdateText.includeRC, isOn: $updates.includeRC)
                    .disabled(updates.working)
                    .accessibilityIdentifier("includeRCToggle")
            }
            if updates.canCheck {
                Button(UpdateText.button) { Task { await updates.check() } }
                    .disabled(updates.working)
                    .accessibilityIdentifier("checkUpdatesButton")
            }
            if let status = updates.status {
                Text(status)
                    .font(.footnote)
                    .accessibilityIdentifier("updateStatus")
            }
            if let page = updates.update?.releaseURL.flatMap(URL.init(string:)),
               page.absoluteString.hasPrefix("https://github.com/pqvolt/pqvolt/releases/") {
                Link(destination: page) {
                    Label("Release page", systemImage: "arrow.down.circle")
                }
                .accessibilityIdentifier("updateReleaseLink")
            }
        } header: {
            Text("Updates")
        } footer: {
            Text("Checks pqvolt's GitHub releases only when you tap. The release's signed release.json is "
                + "verified before it is used. To update, reinstall the new pqvolt-ios.ipa with Sideloadly.")
        }
    }
}
