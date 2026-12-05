import Foundation
import NvoltCore
import XCTest

/// Runs the golden vectors (testdata/vectors, bundled as the "vectors" folder
/// resource of this test bundle) through the gomobile Client.
///
/// No file names or counts are listed here (same rule as the Android
/// VectorsTest): every *.json in the bundled directory must open, and the
/// expected "ok N" is the file count of that directory.
final class VectorsTests: XCTestCase {
    func testVectors() throws {
        let bundle = Bundle(for: VectorsTests.self)
        let vectors = bundle.resourceURL!.appendingPathComponent("vectors", isDirectory: true)
        let files = try FileManager.default.contentsOfDirectory(at: vectors, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "json" }
        // Floor = the 13-file set of rc2; new vectors raise the count automatically.
        XCTAssertGreaterThanOrEqual(files.count, 13, "vectors bundled in \(vectors.path)")

        let dataDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("nvolt-vectors-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dataDir) }


        let client = try XCTUnwrap(MobileNewClient(dataDir.path, ""))
        // String-returning gomobile methods take an NSErrorPointer (not `throws`).
        // A directory runs every *.json in it.
        var error: NSError?
        let result = client.runVectors(vectors.path, error: &error)
        XCTAssertNil(error, "runVectors: \(error?.localizedDescription ?? "")")
        XCTAssertEqual(result, "ok \(files.count)")
    }
}
