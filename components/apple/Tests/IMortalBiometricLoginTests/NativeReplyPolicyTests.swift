import XCTest
@testable import IMortalBiometricLogin

final class NativeReplyPolicyTests: XCTestCase {
    func testCommonProviderFieldVectors() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "native-reply-field-vectors", withExtension: "json"))
        let vectors = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        for field in try XCTUnwrap(vectors["forbiddenFields"] as? [String]) {
            XCTAssertFalse(NativeReplyPolicy.allows(["nested": [field: "SYNTHETIC_PRIVATE_CANARY"]]), field)
        }
        for field in try XCTUnwrap(vectors["publicFields"] as? [String]) {
            XCTAssertTrue(NativeReplyPolicy.allows([field: "public-fixture"]), field)
        }
    }

    func testCredentialAliasesAndPrivateFormatsAreRejected() {
        for field in ["privateKey", "encrypted_private_key", "API-key", "api_secret", "password", "accessToken", "refresh_token", "mnemonic", "seed", "credentials"] {
            XCTAssertFalse(NativeReplyPolicy.allows(["rows": [[field: "SYNTHETIC_SECRET_CANARY"]]]))
        }
        for header in ["PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK"] {
            XCTAssertFalse(NativeReplyPolicy.allows(["message": "-----BEGIN \(header)-----"]))
        }
        for field in ["ｐｏｌｉｃｙ", "ｐｒｉｖａｔｅ＿ｋｅｙ", "ａｐｉ－ｋｅｙ"] {
            XCTAssertFalse(NativeReplyPolicy.allows(["nested": [field: "PUBLIC_FIXTURE"]]), field)
        }
    }
    func testPublicVerificationFieldsRemainUsable() {
        XCTAssertTrue(NativeReplyPolicy.allows(["publicKey": "public", "keyFingerprint": "fingerprint", "signature": "public-signature", "credentialRef": "reference", "private_key_export_allowed": false]))
        XCTAssertTrue(NativeReplyPolicy.allows(["ｐｏｌｉｃｙ＿ｈａｓｈ": "public-fixture"]))
    }
    func testBoundsAndNonFiniteValuesAreRejected() {
        var deep: Any = NSNull()
        for _ in 0..<34 { deep = [deep] }
        for value in [deep, Array(repeating: NSNull(), count: 20001), ["a": String(repeating: "x", count: 150000), "b": String(repeating: "x", count: 150000)], NSNumber(value: Double.infinity)] as [Any] {
            XCTAssertFalse(NativeReplyPolicy.allows(value))
        }
        XCTAssertFalse(NativeReplyPolicy.bounded(Data((String(repeating: "[", count: 34) + "0" + String(repeating: "]", count: 34)).utf8)))
        XCTAssertTrue(NativeReplyPolicy.bounded(Data("{\"message\":\"[brackets in text]\"}".utf8)))
    }
}
