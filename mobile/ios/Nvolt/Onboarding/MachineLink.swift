import Foundation
import NvoltCore

/// A scanned machine QR (`nvolt://machine?id=..&fp=..`, 25.3): the machine
/// ID and its machine code. Parsed only by Go (`MobileParseMachineLink`,
/// strict; a repo link is refused with a message saying so). Nothing secret.
struct MachineLink: Equatable, Sendable {
    let id: String
    let code: String

    private struct Parsed: Decodable {
        let id: String
        let code: String
    }

    static func parse(_ scanned: String) throws -> MachineLink {
        var err: NSError?
        let json = MobileParseMachineLink(scanned, &err)
        if let err { throw VaultError(err.localizedDescription) }
        let p = try JSONDecoder().decode(Parsed.self, from: Data(json.utf8))
        return MachineLink(id: p.id, code: p.code)
    }
}
