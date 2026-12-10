import Foundation
import NvoltCore

/// What a scanned `pqvolt mobile link` QR code asks for: add `repo`, and
/// optionally store `token` as the GitHub token. Parsed only by Go
/// (`MobileParseLink`, strict); never stored or acted on before the user
/// confirms. Its descriptions never contain the token.
struct OnboardingLink: Identifiable, Equatable, Sendable {
    let id = UUID()
    /// Canonical `https://github.com/<owner>/<repo>`.
    let repo: String
    /// nil when the QR code carries no token.
    let token: String?
    /// A signed vault's ID (`&vault=`, 25.4): adding pins it after Go checked
    /// the clone is that vault. nil for unsigned vaults and older QR codes.
    let vaultID: String?

    init(repo: String, token: String?, vaultID: String? = nil) {
        self.repo = repo
        self.token = token
        self.vaultID = vaultID
    }

    var hasToken: Bool { token != nil }

    static func == (a: Self, b: Self) -> Bool { a.repo == b.repo && a.token == b.token && a.vaultID == b.vaultID }

    private struct Parsed: Decodable {
        let repo: String
        let token: String
        let vault_id: String?
    }

    /// Throws for anything that is not a valid onboarding link. Go's error
    /// text never contains the token.
    static func parse(_ scanned: String) throws -> OnboardingLink {
        var err: NSError?
        let json = MobileParseLink(scanned, &err)
        if let err { throw VaultError(err.localizedDescription) }
        let p = try JSONDecoder().decode(Parsed.self, from: Data(json.utf8))
        let vault = p.vault_id ?? ""
        return OnboardingLink(repo: p.repo, token: p.token.isEmpty ? nil : p.token, vaultID: vault.isEmpty ? nil : vault)
    }
}

extension OnboardingLink: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    var description: String {
        "OnboardingLink(repo: \(repo), vault: \(vaultID ?? "none"), token: \(hasToken ? "<hidden>" : "none"))"
    }
    var debugDescription: String { description }
    var customMirror: Mirror { Mirror(self, children: ["repo": repo, "vaultID": vaultID as Any, "hasToken": hasToken]) }
}
