import Foundation

@main struct NativeSigningRouteChecks {
    static func main() throws {
        guard CommandLine.arguments.count == 2 else { fatalError("PUBLIC_VECTOR_PATH_REQUIRED") }
        let data = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
        guard let document = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let cases = document["cases"] as? [[String: Any]], cases.count == 73 else { fatalError("VECTOR_MATRIX_REQUIRED") }
        for row in cases {
            guard let method = row["method"] as? String, let expected = row["allowed"] as? Bool else { fatalError("VECTOR_FIELDS_REQUIRED") }
            let payload = row["payload"] as? [String: Any]
            let intent = payload?["intent"] as? [String: Any]
            let actual = NativeSigningRoutePolicy.allows(method: method, payloadKeys: payload.map { Set($0.keys) }, intentKeys: intent.map { Set($0.keys) }, action: intent?["action"] as? String)
            guard actual == expected, NativeSigningRoutePolicy.route(for: method)?.rawValue == row["route"] as? String else { fatalError("NATIVE_SIGNING_ROUTE_VECTOR_FAILED") }
        }
        print("APPLE_NATIVE_SIGNING_ROUTE_VECTORS_73_PASSED")
    }
}
