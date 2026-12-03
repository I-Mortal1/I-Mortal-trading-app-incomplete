import assert from 'node:assert/strict';import{pathToFileURL}from'node:url';import{resolve}from'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url);
const {createProtectedDeviceLinking}=await import(new URL('protected-device-linking.mjs',root));
const {createHostDevicePairing}=await import(new URL('host-device-pairing.mjs',root));
const {createSharedCustodyLinking}=await import(new URL('shared-custody-linking.mjs',root));
const {createSharedDeviceRevocation}=await import(new URL('shared-device-revocation.mjs',root));
const h=n=>String(n).repeat(64),now=Date.now();
function fixture(kind,point){
 const controller=new AbortController();let afterAbort=0,committed=false,armed=false;const calls=[];
 const capture=(name,value)=>{calls.push(name);if(controller.signal.aborted)afterAbort++;return value;};
 const wrap=(value,name)=>name===point||point==='slot-input'&&name==='input'?new Proxy(value,{ownKeys(target){if(point==='slot-input')armed=true;else controller.abort();return Reflect.ownKeys(target);}}):value;
 const challenge={protocolVersion:'1',challengeId:'one-use',accountId:'public-account',requestingDeviceId:'new-device',requestingDevicePublicKeyDigest:Buffer.alloc(32,1).toString('base64'),challengeNonce:Buffer.alloc(32,2).toString('base64'),intendedOperation:'USER_DEVICE_ENROLLMENT',createdAtUtc:new Date(now).toISOString(),expiresAtUtc:new Date(now+60000).toISOString()};
 const host={protocol:'imortal-host-device-pairing-v1',request_ref:h(1),host_ref:h(4),host_channel_fingerprint:h(5),nonce:h(6),created_at:now,expires_at:now+60000};
 const shared={protocol:'imortal-shared-custody-proposal-v1',request_ref:h(1),proposer_account_ref:h(kind==='shared-join'?6:1),proposer_device_ref:h(kind==='shared-join'?7:2),wallet_ref:h(4),network:'base',profile:'shared-custody-wallet-v1',withdrawal_threshold:2,recovery_scope:'account-and-wallet',nonce:h(5),created_at:now,expires_at:now+60000};
 const approval={...host,approval_ref:h(7),account_ref:h(1),authorization_epoch:1,approver_device_ref:h(2),approver_key_fingerprint:h(3),approved_at:now,root_approval_verified:true,current_approver_verified:true,local_host_channel_verified:true};
 const key={...host,device_ref:h(4),key_fingerprint:h(5),key_created_at:now,created_after_approval:true,nonexportable:true,stored_locally:true,possession_verified:true};
 const native={
  async approve(){return capture('biometric',{});},
  async prepareDeviceRequest(){return capture('generate',wrap(challenge,'generated'));},
  async prepareHostPairing(){return capture('generate',wrap(host,'generated'));},
  async waitHostPairingApproval(){return capture('approval',wrap(approval,'approval'));},
  async createApprovedHostKey(){return capture('host-key',wrap(key,'key'));},
  async completeSharedCustodyDevice(){return capture('shared-key',wrap({request_ref:h(1),account_ref:h(1),device_ref:h(2),administrative_key_fingerprint:h(8),recovery_key_fingerprint:h(9),both_accounts_approved:true,local_hardware_keys_verified:true,private_keys_remain_local:true,created_after_bilateral_approval:true},'local'));}
 };
 const authority={
  async authenticate(){return capture('authenticate',wrap({account_ref:h(1),device_ref:h(2),key_fingerprint:h(3),authorization_epoch:committed?2:1},'session'));},
  async listDevices(){return capture('list',wrap([{device_ref:h(4),label:'Recovery',platform:'Linux',can_unlink:true}],'list'));},
  async verifyDeviceRequest(){return capture('verify',wrap({challengeId:challenge.challengeId,account_ref:h(1),device_ref:h(4),key_fingerprint:h(5),device_key_digest:challenge.requestingDevicePublicKeyDigest,hardware_key_verified:true,new_device_possession_verified:true},'verified'));},
  async linkDevice(){return capture('link',wrap({account_ref:h(1),device_ref:h(4),challengeId:challenge.challengeId,committed:true},'linked'));},
  async revokeDevice(){throw Error('unused');},
  async completeHostPairing(){return capture('host-commit',wrap({...key,account_ref:h(1),authorization_epoch:1,approval_ref:h(7),account_link_committed:true},'linked'));},
  async verifyHostPairingRequest(){return capture('verify',wrap({...host,pending_host_verified:true,attested_channel_verified:true},'verified'));},
  async approveHostPairing(){return capture('host-approval',{...approval,approval_committed:true});},
  async waitHostPairingCompletion(){throw Error('unused');},
  async createSharedCustodyProposal(){return capture('proposal',wrap(shared,'generated'));},
  async awaitSharedCustodyPeer(){return capture('peer',wrap({request_ref:h(1),account_ref:h(6),device_ref:h(7)},'peer'));},
  async verifySharedCustodyProposal(){return capture('verify',wrap({request_ref:h(1),current_proposer_verified:true},'verified'));},
  async joinSharedCustodyProposal(){return capture('join',wrap({request_ref:h(1),account_ref:h(1)},'ticket'));},
  async waitSharedCustodyCompletion(){return capture('finality',wrap({request_ref:h(1),original_wallet_ref:h(4),shared_wallet_ref:h(4),account_refs:[h(1),h(6)],withdrawal_threshold:2,recovery_scope:'account-and-wallet',profile:'shared-custody-wallet-v1',network:'base',participants:wrap([{account_ref:h(1),device_ref:h(2),administrative_key_fingerprint:h(8),recovery_key_fingerprint:h(9)},{account_ref:h(6),device_ref:h(7),administrative_key_fingerprint:h('a'),recovery_key_fingerprint:h('b')}],'participants'),both_accounts_approved:true,both_device_keys_verified:true,contract_finality_verified:true,account_recovery_relationship_committed:true,independent_recovery_policy_verified:true,two_approval_withdrawals_enforced:true},'completion'));},
  async listSharedDevices(){return capture('list',wrap({account_ref:h(1),devices:[wrap({device_ref:h(4),relationship_ref:h(5),label:'Shared',platform:'Android',can_unshare:true},'row')]},'list'));},
  async verifySharedRevocation(){return capture('verify',wrap({account_ref:h(1),original_device_ref:h(2),relationship_ref:h(3),device_ref:h(4),revocation_ref:h(5),relationship_revision:1,original_device_verified:true,supported_contract_revocation_verified:true,withdrawal_policy_preserved:true},'verified'));},
  async revokeSharedDevice(){committed=true;return capture('registry',wrap({account_ref:h(1),device_ref:h(4),relationship_ref:h(3),revocation_ref:h(5),relationship_revision:1,authorization_epoch:2,all_shared_administrative_sessions_revoked:true,shared_recovery_authority_revoked:true,revocation_tombstone_retained:true},'receipt'));}
 };
 const wallets={
  async enrollRecoveryDevice(){return capture('wallet',wrap({account_ref:h(1),device_ref:h(4),all_supported_wallets_confirmed:true},'wallet'));},
  async revokeDeviceAuthority(){throw Error('unused');},
  async revokeSharedDeviceAuthority(){return capture('wallet',wrap({account_ref:h(1),relationship_ref:h(3),device_ref:h(4),revocation_ref:h(5),authorization_epoch:2,all_onchain_administrative_authority_revoked:true,all_delegated_authority_revoked:true,contract_finality_verified:true,withdrawal_policy_preserved:true},'wallet'));}
 };
 const slotPort=port=>point==='slot-input'?new Proxy(port,{getOwnPropertyDescriptor(target,name){if(armed)controller.abort();return Reflect.getOwnPropertyDescriptor(target,name);}}):port;
 const ports={native:slotPort(native),authority:slotPort(authority),wallets:slotPort(wallets),clock:()=>now},options={signal:controller.signal};
 function run(){
  if(kind.startsWith('device')){const api=createProtectedDeviceLinking(ports);return kind==='device-generate'?api.createDeviceRequest(options):kind==='device-list'?api.listDevices(options):api.enrollDevice(wrap(challenge,'input'),options);}
  if(kind.startsWith('host')){const api=createHostDevicePairing(ports);return kind==='host-generate'?api.createHostPairingRequest(options):kind==='host-input'?api.approveHostPairingRequest(wrap(host,'input'),options):api.completeHostPairing(host,options);}
  if(kind==='unshare')return createSharedDeviceRevocation(ports).unshareDevice(h(3),h(4),options);
  const api=createSharedCustodyLinking(ports);
  return kind==='shared-generate'?api.createSharedCustodyRequest(options):kind==='shared-list'?api.listSharedDevices(options):kind==='shared-join'?api.joinSharedCustodyRequest(wrap(shared,'input'),options):api.completeSharedCustodyHost(wrap(shared,'input'),options);
 }
 return{run,controller,calls,late:()=>afterAbort};
}
const cases=[['device','input'],['device','session'],['device','verified'],['device','linked'],['device','wallet'],['device-generate','generated'],['device-list','list'],['host-input','input'],['host-input','verified'],['host-generate','generated'],...['approval','key','linked','wallet'].map(p=>['host',p]),...['input','peer','local','completion','participants'].map(p=>['shared',p]),['shared-generate','generated'],['shared-list','list'],['shared-list','row'],...['input','verified','ticket'].map(p=>['shared-join',p]),...['verified','receipt','wallet'].map(p=>['unshare',p])];
cases.push(...['device','host-input','shared-join'].map(kind=>[kind,'slot-input']));
let checks=0;
for(const [kind,point]of cases){
 const f=fixture(kind,point);await assert.rejects(f.run(),kind+' '+point+' must not report success');checks++;
 assert.equal(f.controller.signal.aborted,true,kind+' '+point+' reached validation hook');checks++;
 assert.equal(f.late(),0,kind+' '+point+' dispatched after validation cancelled');checks++;
}
console.log(`Passed ${checks} assertions across ${cases.length} deterministic metadata-cancellation cases. Synthetic providers; prior commits are not rolled back.`);
