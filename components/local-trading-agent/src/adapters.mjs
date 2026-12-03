import {requireAcceptedTreasuryJitSigning} from './treasury-jit-signing.mjs';

// Retired local adapters must not load exchange SDKs or accept custody data.
export function createLocalAdapter() {
 requireAcceptedTreasuryJitSigning();
 throw Error('TEE_PROTECTED_EXECUTION_REQUIRED');
}
