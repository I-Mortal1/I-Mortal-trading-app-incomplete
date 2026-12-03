package com.imortal.auth

// IDs, challenges and biometric callbacks cannot replace independently admitted
// native enrollment or current scope-bound operation authorization.
internal object DeviceOperationAdmission {
    fun requireEnrollment() { error("DEVICE_ENROLLMENT_ADMISSION_REQUIRED") }
    fun requireRecordAccess() { error("DEVICE_RECORD_ACCESS_ADMISSION_REQUIRED") }
}
