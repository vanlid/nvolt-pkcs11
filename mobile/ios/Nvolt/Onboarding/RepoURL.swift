import Foundation
import NvoltCore

/// A typed repo URL checked by Go (`MobileRepoURLInfo`, the same rules as
/// AddRepo): the canonical URL, the git host whose token AddRepo uses,
/// whether it is GitHub (the app's GitHub token) and the host's default
/// token user name.
struct RepoURLInfo: Decodable, Equatable, Sendable {
    let url: String
    let host: String
    let github: Bool
    let username: String

    /// Throws Go's refusal text (it never echoes a token typed into the URL).
    static func check(_ raw: String) throws -> RepoURLInfo {
        var err: NSError?
        let json = MobileRepoURLInfo(raw, &err)
        if let err { throw VaultError(err.localizedDescription) }
        return try JSONDecoder().decode(RepoURLInfo.self, from: Data(json.utf8))
    }
}
