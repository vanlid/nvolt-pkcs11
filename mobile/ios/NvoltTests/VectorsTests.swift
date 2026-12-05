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

        // Every *.json in the bundled folder must open (as Android's VectorsTest):
        // the expected count comes from the folder; floor = the 13-file rc2 set.
        let count = try FileManager.default.contentsOfDirectory(atPath: vectors.path)
            .filter { $0.hasSuffix(".json") }.count
        XCTAssertGreaterThanOrEqual(count, 13, "expected at least 13 vectors in \(vectors.path)")

        let client = try XCTUnwrap(MobileNewClient(dataDir.path, ""))
        // String-returning gomobile methods take an NSErrorPointer (not `throws`).
        var error: NSError?
        let result = client.runVectors(vectors.path, error: &error)
        XCTAssertNil(error, "runVectors: \(error?.localizedDescription ?? "")")
        XCTAssertEqual(result, "ok \(count)")
    }
}
