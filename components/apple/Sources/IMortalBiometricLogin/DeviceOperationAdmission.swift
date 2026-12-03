// No caller-supplied ID, challenge or biometric result supplies independent
// enrollment/current-operation admission. No accepted native issuer exists yet.
enum DeviceOperationAdmission {
    enum Failure: Error { case enrollmentRequired, recordAccessRequired }
    static func requireEnrollment() throws { throw Failure.enrollmentRequired }
    static func requireRecordAccess() throws { throw Failure.recordAccessRequired }
}
