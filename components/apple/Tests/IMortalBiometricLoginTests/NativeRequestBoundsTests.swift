import Foundation
import XCTest
@testable import IMortalBiometricLogin

final class NativeRequestBoundsTests: XCTestCase {
    func testOrdinaryPublicRequest() {
        XCTAssertTrue(NativeRequestBounds.allows(["method": "status", "payload": [String: Any]()] as [String: Any]))
    }
    func testAsciiBoundary() {
        XCTAssertTrue(NativeRequestBounds.allows(String(repeating: "a", count: 32768)))
        XCTAssertFalse(NativeRequestBounds.allows(String(repeating: "a", count: 32769)))
    }
    func testUtf8Boundary() {
        XCTAssertTrue(NativeRequestBounds.allows(String(repeating: "é", count: 16384)))
        XCTAssertFalse(NativeRequestBounds.allows(String(repeating: "é", count: 16385)))
    }
    func testOversizedDictionaryKey() {
        XCTAssertFalse(NativeRequestBounds.allows([String(repeating: "a", count: 32769): 1]))
    }
    func testAggregateTextBudget() {
        XCTAssertFalse(NativeRequestBounds.allows([String(repeating: "a", count: 20000), String(repeating: "b", count: 20000)]))
    }
    func testNodeBudget() {
        XCTAssertTrue(NativeRequestBounds.allows(Array(repeating: NSNull(), count: 19999)))
        XCTAssertFalse(NativeRequestBounds.allows(Array(repeating: NSNull(), count: 20000)))
    }
    func testDepthBudget() {
        var value: Any = NSNull()
        for _ in 0..<32 { value = [value] }
        XCTAssertTrue(NativeRequestBounds.allows(value))
        XCTAssertFalse(NativeRequestBounds.allows([value]))
    }
    func testNonfiniteAndUnknownValues() {
        XCTAssertFalse(NativeRequestBounds.allows(Double.infinity))
        XCTAssertFalse(NativeRequestBounds.allows(Double.nan))
        XCTAssertFalse(NativeRequestBounds.allows(Date()))
    }
    func testSerializationStillRequiresExactByteLimit() throws {
        let value = ["text": String(repeating: "\n", count: 20000)]
        XCTAssertTrue(NativeRequestBounds.allows(value))
        XCTAssertGreaterThan(try JSONSerialization.data(withJSONObject: value).count, 32768)
    }
}
