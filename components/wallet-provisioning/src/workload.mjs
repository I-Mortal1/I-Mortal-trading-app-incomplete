// Permanently retired software-key reference profile. No imports, constructor
// argument destructuring, callbacks, cryptographic operations or fallback.
// An accepting root/sealer function cannot establish native TEE admission.
// Real provisioning requires a separately accepted device-native implementation.
export function createProvisioningWorkload(_options) {
 throw Error('LEGACY_SOFTWARE_WALLET_PROVISIONING_RETIRED');
}
