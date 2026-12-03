// Closed public records, synthetic providers only. No key generation or network.
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';import {resolve} from 'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url);
const {createHostDevicePairing}=await import(new URL('host-device-pairing.mjs',root));
const now=1700000000000,h=n=>String(n).repeat(64),q={protocol:'imortal-host-device-pairing-v1',request_ref:h(1),host_ref:h(2),host_channel_fingerprint:h(3),nonce:h(4),created_at:now,expires_at:now+60000};
const approval=()=>({...q,approval_ref:h(5),account_ref:h(6),authorization_epoch:1,approver_device_ref:h(7),approver_key_fingerprint:h(8),approved_at:now,root_approval_verified:true,current_approver_verified:true,local_host_channel_verified:true});
const key=()=>({...q,device_ref:h(2),key_fingerprint:h(3),key_created_at:now,created_after_approval:true,nonexportable:true,stored_locally:true,possession_verified:true});
let cases=0;
for(const stage of ['approval','key','commit','proxy']){
 const a=approval(),k=key();let committed,reads=0;
 const wrap=value=>stage==='proxy'?new Proxy(value,{get(_target,key){if(key==='then')return undefined;reads++;throw Error('PROVIDER_GET_MUST_NOT_RUN');}}):value;
 const native={async waitHostPairingApproval(){return wrap(a);},async createApprovedHostKey(request,approved){
  assert(Object.isFrozen(approved));if(stage==='approval')a.account_ref=h(9);
  assert.equal(approved.account_ref,h(6));return wrap(k);
 }};
 const authority={async completeHostPairing(request,approved,hostKey){
  assert(Object.isFrozen(approved)&&Object.isFrozen(hostKey));
  if(stage==='key')k.key_fingerprint=h(9);
  assert.equal(hostKey.key_fingerprint,h(3));assert.equal(approved.account_ref,h(6));
  committed={...hostKey,account_ref:h(6),authorization_epoch:1,approval_ref:h(5),account_link_committed:true};return wrap(committed);
 }};
 const wallets={async enrollRecoveryDevice(approved,linked){
  assert(Object.isFrozen(approved)&&Object.isFrozen(linked));if(stage==='commit')committed.device_ref=h(9);
  assert.equal(linked.device_ref,h(2));return wrap({account_ref:h(6),device_ref:h(2),all_supported_wallets_confirmed:true});
 }};
 assert.equal((await createHostDevicePairing({native,authority,wallets,clock:()=>now}).completeHostPairing(q)).account_link_confirmed,true);assert.equal(reads,0);cases++;
}
for(const field of ['protocol','nonce','created_at','expires_at']){
 let keys=0;const a=approval();a[field]=typeof a[field]==='number'?a[field]+1:'wrong';
 const native={async waitHostPairingApproval(){return a;},async createApprovedHostKey(){keys++;return key();}};
 await assert.rejects(createHostDevicePairing({native,authority:{async completeHostPairing(){}},wallets:{async enrollRecoveryDevice(){}},clock:()=>now}).completeHostPairing(q),/PUBLIC_HOST_APPROVAL_FIELDS_REQUIRED/);
 assert.equal(keys,0);cases++;
}
for(const extra of ['enumerable','hidden','symbol']){
 const complete={...key(),account_ref:h(6),authorization_epoch:1,approval_ref:h(5),host_key_created_after_approval:true,host_key_nonexportable:true,host_key_stored_locally:true,host_possession_verified:true,account_link_committed:true,all_supported_wallets_confirmed:true};
 if(extra==='enumerable')complete.encrypted_private_key='SYNTHETIC';else if(extra==='hidden')Object.defineProperty(complete,'token',{value:'SYNTHETIC'});else complete[Symbol('token')]='SYNTHETIC';
 const authority={async authenticate(){return{account_ref:h(6),device_ref:h(7),key_fingerprint:h(8),authorization_epoch:1};},async verifyHostPairingRequest(){return{...q,pending_host_verified:true,attested_channel_verified:true};},async approveHostPairing(){return{...approval(),approval_committed:true};},async waitHostPairingCompletion(record){assert(Object.isFrozen(record));return complete;}};
 await assert.rejects(createHostDevicePairing({native:{async approve(){return{opaque:true};}},authority,wallets:{},clock:()=>now}).approveHostPairingRequest(q),/PUBLIC_HOST_COMPLETION_FIELDS_REQUIRED/);cases++;
}
{
 const complete={...key(),account_ref:h(6),authorization_epoch:1,approval_ref:h(5),host_key_created_after_approval:true,host_key_nonexportable:true,host_key_stored_locally:true,host_possession_verified:true,account_link_committed:true,all_supported_wallets_confirmed:false};
 let sessions=0;
 const authority={async authenticate(){if(++sessions===3)complete.all_supported_wallets_confirmed=true;return{account_ref:h(6),device_ref:h(7),key_fingerprint:h(8),authorization_epoch:1};},async verifyHostPairingRequest(){return{...q,pending_host_verified:true,attested_channel_verified:true};},async approveHostPairing(){return{...approval(),approval_committed:true};},async waitHostPairingCompletion(){return complete;}};
 await assert.rejects(createHostDevicePairing({native:{async approve(){return{opaque:true};}},authority,wallets:{},clock:()=>now}).approveHostPairingRequest(q),/PROTECTED_HOST_PAIRING_EVIDENCE_REQUIRED/);
 assert.equal(sessions,3);cases++;
}
console.log(`Passed ${cases} host-record snapshot, complete QR binding and closed completion cases. Synthetic providers only.`);
