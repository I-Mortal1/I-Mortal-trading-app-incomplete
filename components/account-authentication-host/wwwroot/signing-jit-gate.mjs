// I_Mortal shared client/service migration block. No secret or signing capability.
// Treasury/JIT native issuance and device/provider enforcement are unaccepted.
// Public handles, fingerprints, UI flags or local config cannot authorize a bypass.
// Replace only after independent measured-runtime and all-platform acceptance.
export function requireAcceptedTreasuryJitSigning(){
 throw Error('TEE_PROTECTED_EXECUTION_REQUIRED');
}
