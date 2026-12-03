import XCTest
@testable import IMortalBiometricLogin

final class DeviceOperationAdmissionTests: XCTestCase {
    private let id = UUID(uuidString: "12345678-1234-4234-8234-123456789ABC")!

    func testLegacyRegistrationSigningIdentityIsPermanentlyRetired() {
        let key = RegistrationDeviceKey(registrationID: id)
        XCTAssertThrowsError(try key.createForAuthorizedRegistration()) { error in
            guard case RegistrationDeviceKey.Failure.legacySigningIdentityRetired = error else {
                return XCTFail("Expected permanent legacy signing-identity retirement")
            }
        }
    }

    func testValidApprovalDescriptorCannotCreateKey() {
        let key = TransactionApprovalKey(approvalID: id)
        XCTAssertThrowsError(try key.createForAuthorizedEnrollment()) { error in
            guard case DeviceOperationAdmission.Failure.enrollmentRequired = error else {
                return XCTFail("Expected enrollment admission denial")
            }
        }
    }

    func testStorageCreationRequiresEnrollmentAdmission() {
        XCTAssertThrowsError(try SessionProtection(registrationID: id).createForAuthorizedEnrollment()) { error in
            guard case DeviceOperationAdmission.Failure.enrollmentRequired = error else {
                return XCTFail("Expected enrollment admission denial")
            }
        }
    }

    func testValidPlaintextRequiresRecordAdmission() {
        XCTAssertThrowsError(try SessionProtection(registrationID: id).protect(Data([1]))) { error in
            guard case DeviceOperationAdmission.Failure.recordAccessRequired = error else {
                return XCTFail("Expected record admission denial")
            }
        }
    }

    func testEnvelopeAdmissionPrecedesCallbacks() {
        var authorized = false
        var registered = false
        let envelope = Data("IMAS001\0".utf8) + Data([1])
        XCTAssertThrowsError(try SessionProtection(registrationID: id).unprotectForAcknowledgement(
            envelope, authorize: { authorized = true }, registerContext: { _ in registered = true })) { error in
                guard case DeviceOperationAdmission.Failure.recordAccessRequired = error else {
                    return XCTFail("Expected record admission denial")
                }
            }
        XCTAssertFalse(authorized)
        XCTAssertFalse(registered)
    }

    func testLegacyCredentialSaveRequiresRecordAdmission() {
        XCTAssertThrowsError(try FaceIDCredentialStore().save(Data([1]), accountID: "public-fixture")) { error in
            guard case DeviceOperationAdmission.Failure.recordAccessRequired = error else {
                return XCTFail("Expected record admission denial")
            }
        }
    }

    func testLegacyCredentialUnlockRequiresRecordAdmission() {
        XCTAssertThrowsError(try FaceIDCredentialStore().unlock(accountID: "public-fixture")) { error in
            guard case DeviceOperationAdmission.Failure.recordAccessRequired = error else {
                return XCTFail("Expected record admission denial")
            }
        }
    }
}
