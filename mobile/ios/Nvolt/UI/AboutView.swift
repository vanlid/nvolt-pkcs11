import SwiftUI

/// Attribution, project link and license (rc2 item 13). The app embeds the
/// Go core, so the full repo LICENSE ships in the bundle: project.yml copies
/// the repo's own LICENSE file as a resource at build time (no copy to drift).
enum About {
    static let attribution =
        "pqvolt — made by vanlid. Unofficial — based on nvolt by iluxav (nvolt.io). Not affiliated with nvolt.io."
    static let repoURL = URL(string: "https://github.com/vanlid/nvolt-pkcs11")!

    /// The bundled LICENSE (MIT with Commons Clause), or nil if missing.
    static func licenseText(bundle: Bundle = .main) -> String? {
        guard let url = bundle.url(forResource: "LICENSE", withExtension: nil) else { return nil }
        return try? String(contentsOf: url, encoding: .utf8)
    }
}

/// The full LICENSE text.
struct LicenseView: View {
    var body: some View {
        ScrollView {
            Text(verbatim: About.licenseText() ?? "The license file is missing from this build.")
                .font(.footnote.monospaced())
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
                .accessibilityIdentifier("licenseText")
        }
        .navigationTitle("License")
        .navigationBarTitleDisplayMode(.inline)
    }
}
