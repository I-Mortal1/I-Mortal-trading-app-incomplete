import {guardDevicePorts,checkedDevicePort,publicDataSnapshot} from './device-operation-guard.mjs';
import {publicDeviceSession} from './public-device-records.mjs';
// Presentation orchestration only. Native/TEE ports verify original-device proof
// and a genuinely supported contract revocation path; flags are not attestation.
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
function publicRecord(value,names,error){
 try{return publicDataSnapshot(value,names);}catch{throw Error(error);}
}

export function createSharedDeviceRevocation({native,authority,wallets}){
 const ports=guardDevicePorts({native,authority,wallets:wallets??{}});
 native=ports.native;authority=ports.authority;wallets=ports.wallets;
 return ports.serialize({async unshareDevice(relationshipRef,deviceRef,{signal}={}){
  const check=()=>signal?.throwIfAborted();check();
  if(!hex(relationshipRef)||!hex(deviceRef))throw Error('SHARED_REVOCATION_REFERENCE_REQUIRED');
  for(const [port,names] of [[native,['approve']],[authority,['authenticate','verifySharedRevocation','revokeSharedDevice']],[wallets,['revokeSharedDeviceAuthority']]])for(const name of names)if(typeof port?.[name]!=='function')throw Error('PROTECTED_SHARED_REVOCATION_UNAVAILABLE');
  const s=publicDeviceSession(await checkedDevicePort(authority,check).authenticate({signal}));check();
  if(!hex(s.account_ref)||!hex(s.device_ref)||!hex(s.key_fingerprint)||!Number.isSafeInteger(s.authorization_epoch)||s.authorization_epoch<0||s.device_ref===deviceRef)throw Error('ORIGINAL_DEVICE_SESSION_REQUIRED');
  let verified=await checkedDevicePort(authority,check).verifySharedRevocation(s,{relationship_ref:relationshipRef,device_ref:deviceRef},{signal});check();
  verified=publicRecord(verified,['account_ref','original_device_ref','relationship_ref','device_ref','revocation_ref','relationship_revision','original_device_verified','supported_contract_revocation_verified','withdrawal_policy_preserved'],'PUBLIC_SHARED_REVOCATION_FIELDS_REQUIRED');
  if(verified?.account_ref!==s.account_ref||verified?.original_device_ref!==s.device_ref||verified?.relationship_ref!==relationshipRef||verified?.device_ref!==deviceRef||!hex(verified?.revocation_ref)||!Number.isSafeInteger(verified?.relationship_revision)||verified.relationship_revision<1||verified.original_device_verified!==true||verified.supported_contract_revocation_verified!==true||verified.withdrawal_policy_preserved!==true)throw Error('VERIFIED_ORIGINAL_DEVICE_AND_REVOCATION_PATH_REQUIRED');
  const target=Object.freeze({relationship_ref:relationshipRef,device_ref:deviceRef,revocation_ref:verified.revocation_ref,relationship_revision:verified.relationship_revision});
  const proof=await checkedDevicePort(native,check).approve({session:s,action:'unshare-device',target,signal});check();if(!proof)throw Error('SECURE_ORIGINAL_DEVICE_APPROVAL_REQUIRED');
  const fresh=publicDeviceSession(await checkedDevicePort(authority,check).authenticate({signal}));check();if(!fresh||['account_ref','device_ref','key_fingerprint','authorization_epoch'].some(k=>fresh[k]!==s[k]))throw Error('ORIGINAL_DEVICE_SESSION_CHANGED');
  let receipt=await checkedDevicePort(authority,check).revokeSharedDevice(s,target,proof,{signal});check();
  receipt=publicRecord(receipt,['account_ref','device_ref','relationship_ref','revocation_ref','relationship_revision','authorization_epoch','all_shared_administrative_sessions_revoked','shared_recovery_authority_revoked','revocation_tombstone_retained'],'PUBLIC_SHARED_REVOCATION_RECEIPT_REQUIRED');
  if(receipt?.account_ref!==s.account_ref||receipt?.device_ref!==deviceRef||receipt?.relationship_ref!==relationshipRef||receipt?.revocation_ref!==target.revocation_ref||receipt?.relationship_revision!==target.relationship_revision||!Number.isSafeInteger(receipt?.authorization_epoch)||receipt.authorization_epoch<=s.authorization_epoch||receipt.all_shared_administrative_sessions_revoked!==true||receipt.shared_recovery_authority_revoked!==true||receipt.revocation_tombstone_retained!==true)throw Error('SHARED_REVOCATION_COMMIT_REQUIRED');
  let result=await checkedDevicePort(wallets,check).revokeSharedDeviceAuthority(receipt,{signal});check();
  result=publicRecord(result,['account_ref','relationship_ref','device_ref','revocation_ref','authorization_epoch','all_onchain_administrative_authority_revoked','all_delegated_authority_revoked','contract_finality_verified','withdrawal_policy_preserved'],'PUBLIC_SHARED_WALLET_REVOCATION_RECEIPT_REQUIRED');
  if(result?.account_ref!==s.account_ref||result?.relationship_ref!==relationshipRef||result?.device_ref!==deviceRef||result?.revocation_ref!==receipt.revocation_ref||result?.authorization_epoch!==receipt.authorization_epoch||result.all_onchain_administrative_authority_revoked!==true||result.all_delegated_authority_revoked!==true||result.contract_finality_verified!==true||result.withdrawal_policy_preserved!==true)throw Error('SHARED_CONTRACT_REVOCATION_NOT_CONFIRMED');
  // The chain wait may outlive the caller's authority. Revalidate against the
  // epoch created by this revocation; never publish success to a stale session.
  const finalSession=publicDeviceSession(await checkedDevicePort(authority,check).authenticate({signal}));check();
  if(['account_ref','device_ref','key_fingerprint'].some(k=>finalSession[k]!==s[k])||finalSession.authorization_epoch!==receipt.authorization_epoch)throw Error('CURRENT_POST_REVOCATION_SESSION_REQUIRED');
  return Object.freeze({relationship_ref:relationshipRef,device_ref:deviceRef,all_shared_authority_revoked:true,contract_finality_verified:true,withdrawal_policy_preserved:true});
 }});
}
