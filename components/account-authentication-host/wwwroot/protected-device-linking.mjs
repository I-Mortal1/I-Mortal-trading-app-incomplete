import {publicDeviceSession,publicLinkedDevices} from './public-device-records.mjs';
// Composition boundary for reviewed native transports, never a browser key store.
// Every port must verify real evidence internally; these checks bind its public
// result to this operation. No globals/HTTP capability flags install these ports.
import {snapshotChallenge} from './qr-challenge.mjs';
import {guardDevicePorts,checkedDevicePort,publicDataSnapshot} from './device-operation-guard.mjs';
import {createHostDevicePairing} from './host-device-pairing.mjs';
import {createSharedCustodyLinking} from './shared-custody-linking.mjs';
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const requireTrue=(v)=>{if(v!==true)throw Error('PROTECTED_DEVICE_EVIDENCE_REQUIRED');};
function publicRecord(value,names){
 try{return publicDataSnapshot(value,names);}catch{throw Error('PUBLIC_DEVICE_OPERATION_FIELDS_REQUIRED');}
}

export function createProtectedDeviceLinking({native,authority,wallets,clock=Date.now}){
  const guard=guardDevicePorts({native,authority,wallets});({native,authority,wallets}=guard);
  for(const [port,methods] of [[native,['approve','prepareDeviceRequest']],[authority,['authenticate','listDevices','verifyDeviceRequest','linkDevice','revokeDevice']],[wallets,['enrollRecoveryDevice','revokeDeviceAuthority']]])
    for(const method of methods)if(typeof port?.[method]!=='function')throw Error('PROTECTED_DEVICE_COMPOSITION_REQUIRED');
  const hostPairing=createHostDevicePairing({native,authority,wallets,clock});
  let busy=false;
  async function operation(signal,fn){if(busy)throw Error('DEVICE_OPERATION_IN_PROGRESS');busy=true;try{signal?.throwIfAborted();return await fn(()=>signal?.throwIfAborted());}finally{busy=false;}}
  async function session(signal,check){const s=await checkedDevicePort(authority,check).authenticate({signal});check();return publicDeviceSession(s);}
  async function currentSession(s,signal,check){const fresh=await session(signal,check);check();if(['account_ref','device_ref','key_fingerprint','authorization_epoch'].some(k=>fresh[k]!==s[k]))throw Error('DEVICE_SESSION_CHANGED');}
  async function approve(s,action,target,signal,check){const proof=await checkedDevicePort(native,check).approve({session:s,action,target,signal});check();if(!proof)throw Error('LOCAL_DEVICE_APPROVAL_REQUIRED');return proof;}
  return guard.serialize({
    ...hostPairing,
    ...createSharedCustodyLinking({native,authority,wallets,clock}),
    async listDevices({signal}={}){return operation(signal,async check=>{const s=await session(signal,check);check();const result=publicLinkedDevices(await checkedDevicePort(authority,check).listDevices(s,{signal}));check();await currentSession(s,signal,check);check();return result;});},
    // Run on the NEW device. Native code creates its own hardware-bound key and
    // publishes only its public digest and one-use QR request.
    async createDeviceRequest({signal}={}){return operation(signal,async check=>{const request=await checkedDevicePort(native,check).prepareDeviceRequest({signal});check();const captured=snapshotChallenge(request,clock());check();return captured;});},
    // The superseded reverse invitation direction is deliberately disabled.
    async createDeviceInvitation(){throw Error('QR_MUST_BE_GENERATED_ON_TARGET_HOST');},
    async redeemDeviceInvitation(){throw Error('SCANNER_MUST_NOT_GENERATE_HOST_KEY');},
    async enrollDevice(input,{signal}={}){return operation(signal,async check=>{
      let request=snapshotChallenge(input,clock());const s=await session(signal,check);check();
      // accountId is the QR protocol's opaque public account identifier; the
      // protected verifier resolves it to account_ref rather than comparing formats.
      const verified=publicRecord(await checkedDevicePort(authority,check).verifyDeviceRequest(s,request,{signal}),['challengeId','account_ref','device_ref','key_fingerprint','device_key_digest','hardware_key_verified','new_device_possession_verified']);check();
      if(verified?.challengeId!==request.challengeId||verified?.account_ref!==s.account_ref||!hex(verified?.device_ref)||!hex(verified?.key_fingerprint)||verified.device_ref===s.device_ref||verified.key_fingerprint===s.key_fingerprint||verified.device_key_digest!==request.requestingDevicePublicKeyDigest)throw Error('DEVICE_REQUEST_BINDING_FAILED');
      requireTrue(verified.hardware_key_verified);requireTrue(verified.new_device_possession_verified);
      const approval=await approve(s,'link-device',request,signal,check);
      // Revalidate expiry after the biometric prompt; root service must consume
      // the nonce exactly once and recheck membership/epoch at commit.
      request=snapshotChallenge(request,clock());await currentSession(s,signal,check);check();
      const linked=publicRecord(await checkedDevicePort(authority,check).linkDevice(s,request,verified,approval,{signal}),['account_ref','device_ref','challengeId','committed']);check();
      if(linked?.account_ref!==s.account_ref||linked?.device_ref!==verified.device_ref||linked?.challengeId!==request.challengeId)throw Error('DEVICE_LINK_COMMIT_REQUIRED');requireTrue(linked.committed);
      // A link commit can outlive the caller's session. Do not start wallet
      // enrollment or publish completion under a different account/epoch.
      await currentSession(s,signal,check);check();
      const permission=publicRecord(await checkedDevicePort(wallets,check).enrollRecoveryDevice(s,linked,{signal}),['account_ref','device_ref','all_supported_wallets_confirmed']);check();
      if(permission?.account_ref!==s.account_ref||permission?.device_ref!==verified.device_ref)throw Error('WALLET_ENROLLMENT_BINDING_FAILED');requireTrue(permission.all_supported_wallets_confirmed);
      await currentSession(s,signal,check);check();
      return Object.freeze({challengeId:request.challengeId,device_key_digest:request.requestingDevicePublicKeyDigest,account_link_confirmed:true,distinct_hardware_key_verified:true,supported_wallet_permissions_confirmed:true});
    });},
    async unlinkDevice(deviceRef,{signal}={}){return operation(signal,async check=>{
      if(!hex(deviceRef))throw Error('INVALID_DEVICE_REFERENCE');const s=await session(signal,check);check();
      const rows=publicLinkedDevices(await checkedDevicePort(authority,check).listDevices(s,{signal}));check();const target=Array.isArray(rows)?rows.find(d=>d.device_ref===deviceRef):null;
      if(!target||target.can_unlink!==true||deviceRef===s.device_ref)throw Error('DEVICE_CANNOT_BE_UNLINKED');
      const approval=await approve(s,'unlink-device',Object.freeze({device_ref:deviceRef}),signal,check);
      // Block account authority first. No rollback can re-enable a compromised
      // device if a chain is unavailable. The server retains a durable pending
      // operation for reconciliation; callers must never blindly repeat a write.
      await currentSession(s,signal,check);check();
      const revoked=publicRecord(await checkedDevicePort(authority,check).revokeDevice(s,deviceRef,approval,{signal}),['account_ref','device_ref','authorization_epoch','account_and_sessions_revoked','revocation_tombstone_retained']);check();
      if(revoked?.account_ref!==s.account_ref||revoked?.device_ref!==deviceRef||!Number.isSafeInteger(revoked.authorization_epoch)||revoked.authorization_epoch<=s.authorization_epoch)throw Error('DEVICE_REVOCATION_COMMIT_REQUIRED');
      requireTrue(revoked.account_and_sessions_revoked);requireTrue(revoked.revocation_tombstone_retained);
      // Use the committed revocation receipt, never the now-stale user session.
      const result=publicRecord(await checkedDevicePort(wallets,check).revokeDeviceAuthority(revoked,{signal}),['account_ref','device_ref','authorization_epoch','all_wallet_and_recovery_authority_revoked','all_delegated_authority_revoked']);check();
      if(result?.account_ref!==s.account_ref||result?.device_ref!==deviceRef||result?.authorization_epoch!==revoked.authorization_epoch)throw Error('WALLET_REVOCATION_BINDING_FAILED');
      requireTrue(result.all_wallet_and_recovery_authority_revoked);requireTrue(result.all_delegated_authority_revoked);
      // Revocation legitimately advances the epoch. Require the same caller
      // under the committed epoch after the potentially long chain wait.
      const finalSession=await session(signal,check);check();
      if(['account_ref','device_ref','key_fingerprint'].some(k=>finalSession[k]!==s[k])||finalSession.authorization_epoch!==revoked.authorization_epoch)throw Error('CURRENT_POST_REVOCATION_SESSION_REQUIRED');
      return Object.freeze({device_ref:deviceRef,all_authority_revoked:true,revocation_tombstone_retained:true});
    });}
  });
}
