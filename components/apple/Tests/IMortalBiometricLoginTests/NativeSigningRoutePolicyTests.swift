import XCTest
import Foundation
@testable import IMortalBiometricLogin

final class NativeSigningRoutePolicyTests: XCTestCase {
    func testSharedRoutingVectors() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "signing-route-vectors", withExtension: "json"))
        let document = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let cases = try XCTUnwrap(document["cases"] as? [[String: Any]])
        XCTAssertEqual(cases.count, 73)
        for row in cases {
            let method = try XCTUnwrap(row["method"] as? String)
            let payload = row["payload"] as? [String: Any]
            let intent = payload?["intent"] as? [String: Any]
            let allowed = NativeJsonBoundary.signingValuesAllowed(method, payload) && NativeSigningRoutePolicy.allows(method: method, payloadKeys: payload.map { Set($0.keys) }, intentKeys: intent.map { Set($0.keys) }, action: intent?["action"] as? String)
            XCTAssertEqual(allowed, try XCTUnwrap(row["allowed"] as? Bool), row["name"] as? String ?? "vector")
            XCTAssertEqual(NativeSigningRoutePolicy.route(for: method)?.rawValue, row["route"] as? String)
        }
    }
}
