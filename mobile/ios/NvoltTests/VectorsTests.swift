import Foundation
import NvoltCore
import XCTest

/// Runs the plan-A golden vectors (testdata/vectors, bundled as the "vectors"
/// folder resource of this test bundle) through the gomobile Client.
final class VectorsTests: XCTestCase {
    func testVectors() throws {
        let bundle = Bundle(for: VectorsTests.self)
        let vectors = bundle.resourceURL!.appendingPathComponent("vectors", isDirectory: true)

        let dataDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("nvolt-vectors-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dataDir) }

        let client = try XCTUnwrap(MobileNewClient(dataDir.path, ""))
        // String-returning gomobile methods take an NSErrorPointer (not `throws`).
        var error: NSError?
        let result = client.runVectors(vectors.path, error: &error)
        XCTAssertNil(error, "runVectors: \(error?.localizedDescription ?? "")")
        XCTAssertEqual(result, "ok 4")
    }
}
