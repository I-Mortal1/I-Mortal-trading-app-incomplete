import XCTest
@testable import IMortalBiometricLogin

final class SessionProtectionTests: XCTestCase {
    func testZeroEnrollmentCannotCreateProtectOrAcknowledge() {
        let storage = SessionProtection(registrationID: UUID(uuidString: "00000000-0000-0000-0000-000000000000")!)
        func expectInvalid(_ operation: () throws -> Void) {
            XCTAssertThrowsError(try operation()) { error in
                switch error {
                case SessionProtection.Failure.invalidRecord: break
                default: XCTFail("Invalid storage enrollment reached a different failure boundary")
                }
            }
        }
        expectInvalid { try storage.createForAuthorizedEnrollment() }
        expectInvalid { _ = try storage.protect(Data([1])) }
        var authorized = false
        var registered = false
        expectInvalid { _ = try storage.unprotectForAcknowledgement(Data("IMAS001\0".utf8) + Data([1]),
            authorize: { authorized = true }, registerContext: { _ in registered = true }) }
        XCTAssertFalse(authorized)
        XCTAssertFalse(registered)
    }
    func testInvalidPlaintextDeniedBeforeKeyAccess() {
        let storage = SessionProtection(registrationID: UUID())
        for data in [Data(), Data(repeating: 1, count: 16385)] {
            XCTAssertThrowsError(try storage.protect(data)) { error in
                guard case SessionProtection.Failure.invalidRecord = error else {
                    return XCTFail("Unexpected failure")
                }
            }
        }
    }
    func testMalformedEnvelopeDeniedBeforeKeyAccess() {
        let storage = SessionProtection(registrationID: UUID())
        for data in [Data(), Data("IMAS001\0".utf8), Data(repeating: 0, count: 128),
                     Data(repeating: 0, count: 18001)] {
            XCTAssertThrowsError(try storage.unprotect(data)) { error in
                guard case SessionProtection.Failure.invalidRecord = error else {
                    return XCTFail("Unexpected failure")
                }
            }
        }
    }
}
