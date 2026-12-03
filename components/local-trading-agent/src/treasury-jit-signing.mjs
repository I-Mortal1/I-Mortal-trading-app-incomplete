// I_Mortal mandatory fail-closed migration gate. No vault or secret capability.
// No independently accepted treasury/JIT provider route exists yet. A caller flag,
// token, path or local config must never promote this to accepted signing.
// Replace only through reviewed native integration + independent release/device
// acceptance; never add a permissive legacy credential fallback.
import {requireAcceptedTreasuryJitSigning} from '../../account-authentication-host/wwwroot/signing-jit-gate.mjs';
export {requireAcceptedTreasuryJitSigning};
// Device-possession and initial session/grant approval are signed domains too.
// No accepted nonexportable threshold/JIT/ZK bootstrap profile exists.
// A future treasury implementation cannot silently enable these legacy proofs.
export function requireAcceptedDeviceApprovalSigningProfile(){
 requireAcceptedTreasuryJitSigning();
 throw Error('DEVICE_APPROVAL_SIGNING_PROFILE_REQUIRED');
}

// Legacy top-up/subscription callbacks are not the mandatory manual device/HSM
// route. Never enable them by making the generic treasury gate return.
export function requireAcceptedManualPaymentSigningProfile(){
 requireAcceptedTreasuryJitSigning();
 throw Error('MANUAL_PAYMENT_SIGNING_PROFILE_REQUIRED');
}
// CEX request signatures/credential authentication need independently reviewed
// protocol, policy and protected provider support; the CEX lane remains held.
export function requireAcceptedCexSigningProfile(){
 requireAcceptedTreasuryJitSigning();
 throw Error('CEX_SIGNING_PROFILE_REQUIRED');
}
