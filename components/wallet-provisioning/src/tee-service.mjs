// Explicit protected enrollment profiles. Never unwraps/migrates a device wallet
// or treats a public signer as a deployed wallet. Mixed v3 labels TEE Ed25519
// separately from HSM keys; no automatic profile detection or fallback.
import {publicAddresses} from './addresses.mjs';
import {digest,ID} from './contract.mjs';

export const TEE_PURPOSE='I-MORTAL/TEE-HSM-KEY-ENROLLMENT/V1';
export const MIXED_TEE_PURPOSE='I-MORTAL/TEE-MIXED-CUSTODY-ENROLLMENT/V1';
export const MIXED_KEY_PROTECTION=Object.freeze({ethereum:'non-exportable-hsm-secp256k1',
 bitcoin:'non-exportable-hsm-secp256k1',solana:'tee-ed25519-hsm-wrapped-dek-v1'});
const profiles=Object.freeze({'hsm-v2':{version:2,purpose:TEE_PURPOSE,location:'attested-tee-hsm',
 create:'createNonExportableKeys',commit:'imortal-tee-key-enrollment-commit-v1'},
 'mixed-tee-solana-v3':{version:3,purpose:MIXED_TEE_PURPOSE,location:'attested-tee-mixed',
 create:'createEnrolledKeys',commit:'imortal-tee-key-enrollment-commit-v2'}});
const hex=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const fields=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
 Object.keys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
const bindingKeys=['version','purpose','custodyLocation','requestId','accountId','deviceId',
 'deviceKeyFingerprint','networkSet','policyDigest','workloadDigest','issuedAt','expiresAt','nonce'];
function bindingFor(value,profile){
 if(!fields(value,bindingKeys)||value.version!==profile.version||value.purpose!==profile.purpose||
    value.custodyLocation!==profile.location||!['mainnet','testnet'].includes(value.networkSet)||
    !['requestId','accountId','deviceId'].every(k=>typeof value[k]==='string'&&ID.test(value[k]))||
    !['deviceKeyFingerprint','policyDigest','workloadDigest','nonce'].every(k=>hex(value[k]))||
    !Number.isSafeInteger(value.issuedAt)||value.issuedAt<0||!Number.isSafeInteger(value.expiresAt)||
    value.expiresAt<=value.issuedAt||value.expiresAt-value.issuedAt>120000)
  throw Error('INVALID_TEE_ENROLLMENT_BINDING');
 return Object.freeze(structuredClone(value));
}
function publicEnrollment(value,binding,profile){
 const mixed=profile.version===3;
 const keys=['version','bindingDigest','enrollmentRef','publicKeys',...(mixed?['keyProtection']:[])];
 if(!fields(value,keys)||value.version!==profile.version||
    value.bindingDigest!==digest(binding)||!hex(value.enrollmentRef)||
    !fields(value.publicKeys,['ethereum','solana','bitcoin']))throw Error('INVALID_HSM_PUBLIC_ENROLLMENT');
 if(mixed&&(!fields(value.keyProtection,Object.keys(MIXED_KEY_PROTECTION))||
    Object.entries(MIXED_KEY_PROTECTION).some(([key,kind])=>value.keyProtection[key]!==kind)))
  throw Error('EXPLICIT_MIXED_CUSTODY_PROTECTION_REQUIRED');
 for(const family of ['ethereum','solana','bitcoin']){
  const length=family==='solana'?64:66;
  if(typeof value.publicKeys[family]!=='string'||!new RegExp(`^[a-f0-9]{${length}}$`).test(value.publicKeys[family]))
   throw Error('INVALID_HSM_PUBLIC_ENROLLMENT');
 }
 if(value.publicKeys.ethereum===value.publicKeys.bitcoin)throw Error('CROSS_CHAIN_KEY_REUSE_FORBIDDEN');
 const signerAddresses=publicAddresses(Object.fromEntries(Object.entries(value.publicKeys)
  .map(([family,key])=>[family,Uint8Array.from(Buffer.from(key,'hex'))])),binding.networkSet);
 return Object.freeze({version:profile.version,custodyLocation:profile.location,networkSet:binding.networkSet,
  ...(mixed?{keyProtection:MIXED_KEY_PROTECTION}:{}),
  accountType:'signer-enrollment-only',signerAddresses,walletAddresses:null,canTransact:false});
}

export class UnavailableTeeEnrollmentRoot {
 async reserve(){throw Error('TEE_HSM_ENROLLMENT_BACKEND_REQUIRED');}
 async verifyCurrent(){return false;}
 async verifyEnrolledKeys(){return false;}
 async commit(){throw Error('TEE_HSM_ENROLLMENT_BACKEND_REQUIRED');}
 async verifyCommit(){return false;}
 async markUncertain(){throw Error('TEE_HSM_ENROLLMENT_BACKEND_REQUIRED');}
}

export function createTeeKeyEnrollmentService({authenticateNativeCaller,root=new UnavailableTeeEnrollmentRoot(),
 keyEnrollment,clock,custodyProfile='hsm-v2'}){
 // Deployment-owned selection, never a request field. A mixed TEE key must not
 // be accepted through the all-HSM/non-exportable enrollment contract.
 const profile=Object.hasOwn(profiles,custodyProfile)?profiles[custodyProfile]:null;
 if(!profile||typeof authenticateNativeCaller!=='function'||typeof keyEnrollment?.[profile.create]!=='function'||
    typeof clock!=='function'||
    ['reserve','verifyCurrent','verifyEnrolledKeys','commit','verifyCommit','markUncertain'].some(k=>typeof root[k]!=='function'))
  throw Error('TEE_HSM_ENROLLMENT_DEPENDENCIES_REQUIRED');
 let lastTime=-1;
 function now(){let value;try{value=clock();}catch{throw Error('TRUSTED_ENROLLMENT_TIME_REQUIRED');}if(!Number.isSafeInteger(value)||value<0||value<lastTime)throw Error('TRUSTED_ENROLLMENT_TIME_REQUIRED');lastTime=value;return value;}
 async function caller(session){
  let value;try{value=structuredClone(await authenticateNativeCaller(session));}catch{throw Error('REGISTERED_NATIVE_DEVICE_REQUIRED');}
  if(!value||!['accountId','deviceId'].every(k=>typeof value[k]==='string'&&ID.test(value[k]))||!hex(value.deviceKeyFingerprint))
   throw Error('REGISTERED_NATIVE_DEVICE_REQUIRED');
  return Object.freeze({accountId:value.accountId,deviceId:value.deviceId,deviceKeyFingerprint:value.deviceKeyFingerprint});
 }
 function fresh(binding){const time=now();if(!(binding.issuedAt<=time&&time<binding.expiresAt))throw Error('TEE_ENROLLMENT_EXPIRED');}
 async function current(session,binding,identity,phase){
  fresh(binding);
  const latest=await caller(session);
  if(Object.keys(identity).some(k=>identity[k]!==latest[k])||
     ['accountId','deviceId','deviceKeyFingerprint'].some(k=>binding[k]!==identity[k])||
     await root.verifyCurrent(binding,identity,phase)!==true)throw Error('TEE_ENROLLMENT_NOT_CURRENT');
  // Native identity/current-policy resolution may have been slow.
  fresh(binding);
  return true;
 }
 return Object.freeze({async enroll(session,request){
  if(!fields(request,['networkSet'])||!['mainnet','testnet'].includes(request.networkSet))throw Error('INVALID_TEE_ENROLLMENT_REQUEST');
  const networkSet=request.networkSet,identity=await caller(session);
  now();
  // Root reserve is the durable once-only gate BEFORE native HSM key creation.
  // Its implementation must scope the registered device, workload, independent
  // key roles/ACLs and existing enrollment. No local DB or in-memory fallback.
  let binding;
  try{binding=bindingFor(await root.reserve(identity,networkSet),profile);}
  catch{throw Error('TEE_ENROLLMENT_RESERVATION_DENIED_OR_UNCERTAIN');}
  try{
   if(binding.networkSet!==networkSet)throw Error('TEE_ENROLLMENT_NOT_CURRENT');
   await current(session,binding,identity,'pending');
   const result=structuredClone(await keyEnrollment[profile.create](binding,{
    authorize:()=>current(session,binding,identity,'pending')
   }));
   const response=publicEnrollment(result,binding,profile);
   await current(session,binding,identity,'pending');
   // Independent registry verification must establish actual attested hardware,
   // key generation/provenance, non-exportability and dedicated owner roles.
   if(await root.verifyEnrolledKeys(binding,structuredClone(result))!==true)throw Error('HSM_ENROLLMENT_PROVENANCE_REQUIRED');
   await current(session,binding,identity,'pending');
   const commit=structuredClone(await root.commit(binding,structuredClone(result)));
   const expected={protocol:profile.commit,bindingDigest:digest(binding),
    enrollmentDigest:digest(result),enrollmentRef:result.enrollmentRef};
   if(!fields(commit,Object.keys(expected))||Object.keys(expected).some(k=>expected[k]!==commit[k])||
      await root.verifyCommit(binding,structuredClone(commit))!==true)throw Error('DURABLE_TEE_ENROLLMENT_COMMIT_REQUIRED');
   await current(session,binding,identity,'committed');
   return response;
  }catch{
   try{await root.markUncertain(binding);}catch{}
   throw Error('TEE_KEY_ENROLLMENT_REQUIRES_RECONCILIATION');
  }
 }});
}
