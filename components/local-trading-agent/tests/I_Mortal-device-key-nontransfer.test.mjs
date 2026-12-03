// I_Mortal public non-secret labels only; no device keys or encrypted key blobs.
import test from 'node:test';
import assert from 'node:assert/strict';
import {publicReply} from '../src/public-native-reply.mjs';
import {snapshotManualPlanData} from '../src/manual-plan-snapshot.mjs';
import {requireAcceptedTreasuryJitSigning} from '../src/treasury-jit-signing.mjs';
const aliases=['encryptedDeviceKey','wrappedOwnerKey','sealed_registration_key','deviceKeyBlob','owner_key_backup','registrationKeyCiphertext','deviceKeyShare','ownerKeyExport','encrypted_key','wrapped_key','key_blob','key_material'];
function denied(value){assert.throws(()=>publicReply(value),/^Error: NATIVE_PUBLIC_REPLY_REQUIRED$/);assert.throws(()=>snapshotManualPlanData(value),/^Error: CHAT_TRANSACTION_NOT_CONFIGURED$/);}
test('I_Mortal shared public/manual boundaries reject original-key transfer aliases',()=>{
 for(const name of aliases)denied({[name]:'public-fixture-not-key-material'});
});
test('I_Mortal nesting does not hide wrapped device or owner key objects',()=>{
 for(const name of aliases)denied({publicEnvelope:{[name]:{publicFixture:'not-key-material'}}});
});
test('I_Mortal public identifiers remain usable without transferring key material',()=>{
 const value={devicePublicKey:'public-key-fixture',ownerKeyFingerprint:'a'.repeat(64),registrationKeyRef:'opaque-device-reference',operationHandle:'opaque-short-lived-handle'};
 assert.deepEqual({...publicReply(value)},value);assert.deepEqual({...snapshotManualPlanData(value)},value);
});
test('I_Mortal rejected device-key wrapper accessors are never invoked',()=>{
 let touched=0;denied({get encryptedDeviceKey(){touched++;throw Error('UNEXPECTED_KEY_ACCESS');}});assert.equal(touched,0);
});
test('I_Mortal encrypted-key and public-reference claims cannot activate a JIT signer',()=>{
 assert.throws(()=>requireAcceptedTreasuryJitSigning({accepted:true,devicePublicKey:'public-key-fixture',encryptedDeviceKey:'public-fixture-not-a-key'}),/^Error: TEE_PROTECTED_EXECUTION_REQUIRED$/);
});
