// pqvolt-se: Secure Enclave helper for pqvolt (macOS, Apple silicon / T2).
//
// Build: `make pqvolt-se` (swiftc, Swift 6). pqvolt finds it next to its own
// executable, then in PATH. Formerly named nvolt-se; pqvolt still finds an
// installed nvolt-se. It stores no names of its own (blob paths come from pqvolt).
//
// Interface (JSON on stdin/stdout):
//
//	pqvolt-se create --out <blob-path>
//	    -> stdout {"public_key_der_b64": "<SPKI DER, base64>"}
//	    Creates a SecureEnclave.P256.KeyAgreement key and writes its
//	    dataRepresentation (an opaque blob only this Mac's Secure Enclave can
//	    use) to <blob-path>, mode 0600. Refuses an existing file.
//	pqvolt-se ecdh --key <blob-path>
//	    stdin {"peer_b64": "<65-byte uncompressed P-256 point, base64>"}
//	    -> stdout {"shared_b64": "<32-byte ECDH x-coordinate, base64>"}
//	pqvolt-se version
//	    -> stdout {"version": "1"}
//
// Errors: exit status 1 and {"error": "<message>"} on stdout (stdout carries
// exactly one JSON object in every case; stderr is not used).

import CryptoKit
import Foundation

struct CreateOut: Encodable { let public_key_der_b64: String }
struct ECDHIn: Decodable { let peer_b64: String }
struct ECDHOut: Encodable { let shared_b64: String }
struct ErrorOut: Encodable { let error: String }
struct VersionOut: Encodable { let version: String }

func emit<T: Encodable>(_ v: T) {
    let enc = JSONEncoder()
    enc.outputFormatting = [.sortedKeys]
    guard let data = try? enc.encode(v) else {
        FileHandle.standardOutput.write(Data("{\"error\":\"pqvolt-se: cannot encode output\"}\n".utf8))
        exit(1)
    }
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data("\n".utf8))
}

func fail(_ msg: String) -> Never {
    emit(ErrorOut(error: msg))
    exit(1)
}

func usage() -> Never {
    fail("usage: pqvolt-se create --out <blob-path> | pqvolt-se ecdh --key <blob-path> | pqvolt-se version")
}

/// Value of `--name <value>` in args (exactly one pair expected).
func flag(_ args: [String], _ name: String) -> String {
    guard args.count == 2, args[0] == name, !args[1].isEmpty else { usage() }
    return args[1]
}

/// Writes data to path with O_CREAT|O_EXCL and mode 0600.
func writeNew(_ path: String, _ data: Data) throws {
    let fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0o600)
    if fd < 0 {
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno),
                      userInfo: [NSLocalizedDescriptionKey: "cannot create \(path): \(String(cString: strerror(errno)))"])
    }
    var ok = true
    var errText = ""
    data.withUnsafeBytes { (buf: UnsafeRawBufferPointer) in
        var off = 0
        while off < buf.count {
            let n = write(fd, buf.baseAddress! + off, buf.count - off)
            if n <= 0 {
                ok = false
                errText = String(cString: strerror(errno))
                return
            }
            off += n
        }
    }
    if ok && fsync(fd) != 0 {
        ok = false
        errText = String(cString: strerror(errno))
    }
    close(fd)
    if !ok {
        unlink(path)
        throw NSError(domain: NSPOSIXErrorDomain, code: 0,
                      userInfo: [NSLocalizedDescriptionKey: "cannot write \(path): \(errText)"])
    }
}

func create(_ out: String) -> Never {
    guard SecureEnclave.isAvailable else { fail("Secure Enclave is not available on this Mac") }
    let key: SecureEnclave.P256.KeyAgreement.PrivateKey
    do {
        key = try SecureEnclave.P256.KeyAgreement.PrivateKey()
    } catch {
        fail("create Secure Enclave key: \(error)")
    }
    do {
        try writeNew(out, key.dataRepresentation)
    } catch {
        fail(error.localizedDescription)
    }
    emit(CreateOut(public_key_der_b64: key.publicKey.derRepresentation.base64EncodedString()))
    exit(0)
}

func ecdh(_ keyPath: String) -> Never {
    let blob: Data
    do {
        blob = try Data(contentsOf: URL(fileURLWithPath: keyPath))
    } catch {
        fail("read key blob \(keyPath): \(error.localizedDescription)")
    }
    let input = FileHandle.standardInput.readDataToEndOfFile()
    let req: ECDHIn
    do {
        req = try JSONDecoder().decode(ECDHIn.self, from: input)
    } catch {
        fail("bad ecdh request on stdin: \(error)")
    }
    guard let peerBytes = Data(base64Encoded: req.peer_b64) else { fail("peer_b64 is not base64") }
    let key: SecureEnclave.P256.KeyAgreement.PrivateKey
    do {
        key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob)
    } catch {
        fail("load Secure Enclave key \(keyPath) (blob from another Mac, or corrupt?): \(error)")
    }
    let peer: P256.KeyAgreement.PublicKey
    do {
        peer = try P256.KeyAgreement.PublicKey(x963Representation: peerBytes)
    } catch {
        fail("peer is not an uncompressed P-256 point: \(error)")
    }
    let shared: SharedSecret
    do {
        shared = try key.sharedSecretFromKeyAgreement(with: peer)
    } catch {
        fail("ecdh: \(error)")
    }
    let raw = shared.withUnsafeBytes { Data($0) }
    emit(ECDHOut(shared_b64: raw.base64EncodedString()))
    exit(0)
}

let argv = Array(CommandLine.arguments.dropFirst())
guard let cmd = argv.first else { usage() }
let rest = Array(argv.dropFirst())
switch cmd {
case "create":
    create(flag(rest, "--out"))
case "ecdh":
    ecdh(flag(rest, "--key"))
case "version":
    emit(VersionOut(version: "1"))
    exit(0)
default:
    usage()
}
