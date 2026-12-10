import Foundation
import NvoltCore

/// The onboarding link Show QR encodes, built by Go (`MobileBuildLink`, the
/// same function as `pqvolt mobile link`), so a QR from the app and from the
/// CLI never differ. GitHub repos only; `token` nil for a repo-only link.
enum RepoLink {
    /// Throws Go's refusal (other git hosts, bad token); it never contains the token.
    static func build(repo: String, token: String?) throws -> String {
        var err: NSError?
        let link = MobileBuildLink(repo, token ?? "", &err)
        if let err { throw VaultError(err.localizedDescription) }
        return link
    }
}
