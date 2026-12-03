// I_Mortal unselected public codec. No channel authentication or authority.
import Foundation

struct I_MortalPublicWorkloadResult {
    let requestID: String
    let state: String
    let reason: String
}

enum I_MortalPublicResultError: Error { case invalid }

func I_MortalParsePublicWorkloadResult(
    _ wire: Data, expectedRequestID: String
) throws -> I_MortalPublicWorkloadResult {
    func deny() throws -> Never { throw I_MortalPublicResultError.invalid }
    let requestBytes = Array(expectedRequestID.utf8)
    guard requestBytes.count == 32,
          requestBytes.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
          (1...512).contains(wire.count),
          String(data: wire, encoding: .utf8) != nil else { try deny() }
    let bytes = Array(wire)
    var position = 0
    func skip() {
        while position < bytes.count && [UInt8(32), 9, 10, 13].contains(bytes[position]) {
            position += 1
        }
    }
    func take(_ value: UInt8) throws {
        guard position < bytes.count && bytes[position] == value else { try deny() }
        position += 1
    }
    func string() throws -> String {
        let start = position
        try take(34)
        while position < bytes.count {
            let byte = bytes[position]
            position += 1
            if byte == 92 {
                guard position < bytes.count else { try deny() }
                position += 1
            } else if byte == 34 {
                // Decode one JSON string token only. Never decode an object
                // through a duplicate-overwriting dictionary parser.
                let token = Data(bytes[start..<position])
                guard let value = try? JSONSerialization.jsonObject(
                    with: token, options: [.fragmentsAllowed]
                ) as? String else { try deny() }
                return value
            }
        }
        try deny()
    }
    skip()
    try take(123)
    skip()
    var fields: [String: String] = [:]
    if position < bytes.count && bytes[position] != 125 {
        while true {
            let name = try string()
            guard ["protocol", "request_id", "state", "reason"].contains(name),
                  fields[name] == nil else { try deny() }
            skip()
            try take(58)
            skip()
            fields[name] = try string()
            skip()
            if position >= bytes.count || bytes[position] != 44 { break }
            position += 1
            skip()
        }
    }
    try take(125)
    skip()
    let reasons: [String: Set<String>] = [
        "unavailable": ["not_admitted", "unsupported", "expired", "revoked"],
        "retired": ["completed", "cancelled"],
        "retirement_uncertain": ["cleanup_unconfirmed"]
    ]
    guard position == bytes.count, fields.count == 4,
          fields["protocol"] == "I_Mortal.public-workload-result.v1",
          fields["request_id"] == expectedRequestID,
          let state = fields["state"], let reason = fields["reason"],
          reasons[state]?.contains(reason) == true else { try deny() }
    return I_MortalPublicWorkloadResult(requestID: expectedRequestID, state: state, reason: reason)
}
