import Foundation

/// This iPhone's identity per joined repo (ruling R6): {machineID, framed
/// sealed blob}. The blob only references the Keychain item, so the file
/// holds no secret.
@MainActor
protocol IdentityStore: AnyObject {
    func all() -> [String: RepoIdentity]
    func identity(for repoID: String) -> RepoIdentity?
    func set(_ identity: RepoIdentity, for repoID: String) throws
    func remove(_ repoID: String) throws
}

/// JSON file `identities.json` in the app's data directory.
final class FileIdentityStore: IdentityStore {
    private let url: URL
    private var cache: [String: RepoIdentity]

    init(directory: URL) {
        url = directory.appendingPathComponent("identities.json")
        cache = (try? JSONDecoder().decode([String: RepoIdentity].self, from: Data(contentsOf: url))) ?? [:]
    }

    func all() -> [String: RepoIdentity] { cache }
    func identity(for repoID: String) -> RepoIdentity? { cache[repoID] }

    func set(_ identity: RepoIdentity, for repoID: String) throws {
        var next = cache
        next[repoID] = identity
        try write(next)
    }

    func remove(_ repoID: String) throws {
        var next = cache
        next[repoID] = nil
        try write(next)
    }

    private func write(_ next: [String: RepoIdentity]) throws {
        try JSONEncoder().encode(next).write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        cache = next
    }
}

/// UI tests.
final class MemoryIdentityStore: IdentityStore {
    private var items: [String: RepoIdentity]
    init(_ items: [String: RepoIdentity] = [:]) { self.items = items }
    func all() -> [String: RepoIdentity] { items }
    func identity(for repoID: String) -> RepoIdentity? { items[repoID] }
    func set(_ identity: RepoIdentity, for repoID: String) throws { items[repoID] = identity }
    func remove(_ repoID: String) throws { items[repoID] = nil }
}
