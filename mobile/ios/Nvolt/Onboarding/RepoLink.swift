import Foundation
import NvoltCore

/// The onboarding link Show QR encodes, built by Go (`MobileBuildLink`, the
/// same function as `pqvolt mobile link`), so a QR from the app and from the
/// CLI never differ. GitHub repos only; `token` nil for a repo-only link.
enum RepoLink {
    /// Throws Go's refusal (other git hosts, bad token); it never contains the token.
    static func build(repo: String, token: String?) throws -> String {
        try build(repo: repo, vaultID: nil, token: token)
    }

    /// With a signed vault's ID (the one this device pinned, never one read
    /// from repo content alone): `&vault=` lets the scanning device pin it
    /// without asking (Go BuildLinkWithVault, the same builder).
    static func build(repo: String, vaultID: String?, token: String?) throws -> String {
        var err: NSError?
        let link = MobileBuildLinkWithVault(repo, vaultID ?? "", token ?? "", &err)
        if let err { throw VaultError(err.localizedDescription) }
        return link
    }
}
