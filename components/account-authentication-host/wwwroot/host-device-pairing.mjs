import {guardDevicePorts,checkedDevicePort,publicDataJson,publicDataSnapshot} from './device-operation-guard.mjs';
import {publicDeviceSession} from './public-device-records.mjs';
// A QR identifies the DISPLAYING host and its attested pending channel, not a
// signing key. Enrollment keys are created locally on that host AFTER approval.
const fields=['protocol','request_ref','host_ref','host_channel_fingerprint','nonce','created_at','expires_at'];
const keyFields=[...fields,'device_ref','key_fingerprint','key_created_at','created_after_approval','nonexportable','stored_locally','possession_verified'];
const approvalFields=[...fields,'approval_ref','account_ref','authorization_epoch','approver_device_ref','approver_key_fingerprint','approved_at','root_approval_verified','current_approver_verified','local_host_channel_verified'];
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
// Providers retain their returned objects. Never carry those mutable references
// across another await or pass them to a different authority/provider.
function publicHostResult(value,names,error){
 try{return publicDataSnapshot(value,names);}catch{throw Error(error);}
}
function publicHostRecord(value,names,request,error){
 const copy=publicHostResult(value,names,error);
 if(fields.some(k=>copy[k]!==request[k]))throw Error(error);
 return copy;
}

export function parseHostPairingRequest(text,now=Date.now()){
 if(!Number.isSafeInteger(now)||now<0||typeof text!=='string'||new TextEncoder().encode(text).length>2048)throw Error('INVALID_HOST_PAIRING_REQUEST');
 let v;try{v=JSON.parse(text);}catch{throw Error('INVALID_HOST_PAIRING_REQUEST');}
 const keys=[...text.matchAll(/"((?:\\.|[^"\\])*)"\s*:/g)].map(m=>JSON.parse(`"${m[1]}"`));
 if(!v||Array.isArray(v)||keys.length!==fields.length||new Set(keys).size!==fields.length||Object.keys(v).length!==fields.length||fields.some(k=>!Object.hasOwn(v,k))||v.protocol!=='imortal-host-device-pairing-v1')throw Error('INVALID_HOST_PAIRING_REQUEST');
 for(const k of ['request_ref','host_ref','host_channel_fingerprint','nonce'])if(!hex(v[k]))throw Error('INVALID_HOST_PAIRING_REQUEST');
 if(!Number.isSafeInteger(v.created_at)||!Number.isSafeInteger(v.expires_at)||v.created_at<0||v.created_at>now+30000||v.expires_at<=now||v.expires_at<=v.created_at||v.expires_at-v.created_at>300000)throw Error('EXPIRED_HOST_PAIRING_REQUEST');
 return Object.freeze(Object.fromEntries(fields.map(k=>[k,v[k]])));
}
export function snapshotHostPairingRequest(value,now=Date.now()){
 return parseHostPairingRequest(publicDataJson(value,fields),now);
}
export function drawHostPairingRequest(canvas,request,encoder){
 const text=publicDataJson(snapshotHostPairingRequest(request),fields);if(typeof encoder!=='function')throw Error('QR_ENCODER_REQUIRED');
 const qr=encoder(0,'M');qr.addData(text,'Byte');qr.make();const count=qr.getModuleCount(),scale=6,quiet=4;canvas.width=canvas.height=(count+quiet*2)*scale;
 const ctx=canvas.getContext('2d');ctx.fillStyle='#fff';ctx.fillRect(0,0,canvas.width,canvas.height);ctx.fillStyle='#000';
 for(let y=0;y<count;y++)for(let x=0;x<count;x++)if(qr.isDark(y,x))ctx.fillRect((x+quiet)*scale,(y+quiet)*scale,scale,scale);
}
export function createHostDevicePairing({native,authority,wallets,clock=Date.now}){
 const ports=guardDevicePorts({native,authority,wallets:wallets??{}});
 ({native,authority,wallets}=ports);
 let busy=false;
 const methods=(p,names)=>{for(const n of names)if(typeof p?.[n]!=='function')throw Error('PROTECTED_HOST_PAIRING_SERVICE_REQUIRED');};
 const yes=v=>{if(v!==true)throw Error('PROTECTED_HOST_PAIRING_EVIDENCE_REQUIRED');};
 const bound=(v,q)=>{if(v?.request_ref!==q.request_ref||v?.host_ref!==q.host_ref||v?.host_channel_fingerprint!==q.host_channel_fingerprint)throw Error('HOST_PAIRING_BINDING_FAILED');};
 async function run(signal,fn){if(busy)throw Error('HOST_PAIRING_IN_PROGRESS');busy=true;try{signal?.throwIfAborted();return await fn(()=>signal?.throwIfAborted());}finally{busy=false;}}
 return ports.serialize({
  // Runs on the QR DISPLAYING machine. No wallet/device enrollment key is made.
  createHostPairingRequest({signal}={}){return run(signal,async check=>{
   methods(native,['prepareHostPairing']);const q=await checkedDevicePort(native,check).prepareHostPairing({signal});check();const captured=snapshotHostPairingRequest(q,clock());check();return captured;
  });},
  // Runs on the original SCANNING machine. It approves the exact host/channel;
  // it never invokes any host/new-device key generation method.
  approveHostPairingRequest(input,{signal}={}){return run(signal,async check=>{
   methods(native,['approve']);methods(authority,['authenticate','verifyHostPairingRequest','approveHostPairing','waitHostPairingCompletion']);
   let q=snapshotHostPairingRequest(input,clock());const s=publicDeviceSession(await checkedDevicePort(authority,check).authenticate({signal}));check();
   if(!hex(s?.account_ref)||!hex(s?.device_ref)||!hex(s?.key_fingerprint)||!Number.isSafeInteger(s?.authorization_epoch)||s.authorization_epoch<0)throw Error('CURRENT_DEVICE_SESSION_REQUIRED');
   async function currentSession(){const fresh=publicDeviceSession(await checkedDevicePort(authority,check).authenticate({signal}));check();if(!fresh||['account_ref','device_ref','key_fingerprint','authorization_epoch'].some(k=>fresh[k]!==s[k]))throw Error('HOST_APPROVER_SESSION_CHANGED');}
   const host=publicHostRecord(await checkedDevicePort(authority,check).verifyHostPairingRequest(s,q,{signal}),[...fields,'pending_host_verified','attested_channel_verified'],q,'PUBLIC_HOST_VERIFICATION_FIELDS_REQUIRED');check();bound(host,q);yes(host.pending_host_verified);yes(host.attested_channel_verified);
   if(host?.host_ref===s.device_ref)throw Error('NEW_HOST_REQUIRED');
   const proof=await checkedDevicePort(native,check).approve({session:s,action:'link-displayed-host',target:q,signal});check();if(!proof)throw Error('LOCAL_DEVICE_APPROVAL_REQUIRED');q=snapshotHostPairingRequest(q,clock());await currentSession();check();
   let approved=await checkedDevicePort(authority,check).approveHostPairing(s,q,proof,{signal});check();approved=publicHostRecord(approved,[...approvalFields,'approval_committed'],q,'PUBLIC_HOST_APPROVAL_FIELDS_REQUIRED');bound(approved,q);
   if(approved?.account_ref!==s.account_ref||approved?.authorization_epoch!==s.authorization_epoch||!hex(approved?.approval_ref))throw Error('HOST_APPROVAL_BINDING_FAILED');yes(approved.approval_committed);if(!Number.isSafeInteger(approved.approved_at)||approved.approved_at<q.created_at||approved.approved_at>=q.expires_at||approved.approved_at>clock())throw Error('HOST_APPROVAL_TIME_REQUIRED');
   let complete=await checkedDevicePort(authority,check).waitHostPairingCompletion(approved,{signal});check();
   complete=publicHostRecord(complete,[...keyFields,'account_ref','authorization_epoch','approval_ref','host_key_created_after_approval','host_key_nonexportable','host_key_stored_locally','host_possession_verified','account_link_committed','all_supported_wallets_confirmed'],q,'PUBLIC_HOST_COMPLETION_FIELDS_REQUIRED');bound(complete,q);
   if(complete?.account_ref!==s.account_ref||complete?.authorization_epoch!==s.authorization_epoch||complete?.approval_ref!==approved.approval_ref||!hex(complete?.device_ref)||!hex(complete?.key_fingerprint)||complete.device_ref===s.device_ref||complete.key_fingerprint===s.key_fingerprint||!Number.isSafeInteger(complete.key_created_at)||complete.key_created_at<approved.approved_at||complete.key_created_at>=q.expires_at||complete.key_created_at>clock())throw Error('HOST_COMPLETION_BINDING_FAILED');
   await currentSession();check();
   for(const k of ['host_key_created_after_approval','host_key_nonexportable','host_key_stored_locally','host_possession_verified','account_link_committed','all_supported_wallets_confirmed'])yes(complete[k]);
   return Object.freeze({request_ref:q.request_ref,host_ref:q.host_ref,account_link_confirmed:true,distinct_hardware_key_verified:true,supported_wallet_permissions_confirmed:true});
  });},
  // Runs only on the DISPLAYING host. The native implementation pins its local
  // pending request/channel, verifies the root approval and creates the key once.
  completeHostPairing(input,{signal}={}){return run(signal,async check=>{
   methods(native,['waitHostPairingApproval','createApprovedHostKey']);methods(authority,['completeHostPairing']);methods(wallets,['enrollRecoveryDevice']);
   const q=snapshotHostPairingRequest(input,clock());
   let approval=await checkedDevicePort(native,check).waitHostPairingApproval(q,{signal});check();approval=publicHostRecord(approval,approvalFields,q,'PUBLIC_HOST_APPROVAL_FIELDS_REQUIRED');bound(approval,q);
   if(!hex(approval?.approval_ref)||!hex(approval?.account_ref)||!Number.isSafeInteger(approval?.authorization_epoch)||approval.authorization_epoch<0||!hex(approval?.approver_device_ref)||!hex(approval?.approver_key_fingerprint)||!Number.isSafeInteger(approval?.approved_at)||approval.approved_at<q.created_at||approval.approved_at>=q.expires_at||approval.approved_at>clock())throw Error('CURRENT_HOST_APPROVAL_REQUIRED');
   yes(approval.root_approval_verified);yes(approval.current_approver_verified);yes(approval.local_host_channel_verified);
   snapshotHostPairingRequest(q,clock());
   let key=await checkedDevicePort(native,check).createApprovedHostKey(q,approval,{signal});check();key=publicHostRecord(key,keyFields,q,'PUBLIC_HOST_KEY_FIELDS_REQUIRED');bound(key,q);
   if(!hex(key?.device_ref)||!hex(key?.key_fingerprint)||key.device_ref===approval.approver_device_ref||key.key_fingerprint===approval.approver_key_fingerprint||!Number.isSafeInteger(key.key_created_at)||key.key_created_at<approval.approved_at||key.key_created_at>=q.expires_at||key.key_created_at>clock())throw Error('DISTINCT_LOCAL_HOST_KEY_REQUIRED');
   for(const k of ['created_after_approval','nonexportable','stored_locally','possession_verified'])yes(key[k]);
   snapshotHostPairingRequest(q,clock());
   let linked=await checkedDevicePort(authority,check).completeHostPairing(q,approval,key,{signal});check();linked=publicHostRecord(linked,[...keyFields,'account_ref','authorization_epoch','approval_ref','account_link_committed'],q,'PUBLIC_HOST_COMMIT_FIELDS_REQUIRED');bound(linked,q);
   if(linked?.account_ref!==approval.account_ref||linked?.device_ref!==key.device_ref||linked?.key_fingerprint!==key.key_fingerprint||linked?.approval_ref!==approval.approval_ref||linked?.authorization_epoch!==approval.authorization_epoch)throw Error('HOST_ENROLLMENT_COMMIT_REQUIRED');yes(linked.account_link_committed);
   const enrolled=publicHostResult(await checkedDevicePort(wallets,check).enrollRecoveryDevice(approval,linked,{signal}),['account_ref','device_ref','all_supported_wallets_confirmed'],'PUBLIC_HOST_WALLET_FIELDS_REQUIRED');check();if(enrolled?.account_ref!==approval.account_ref||enrolled?.device_ref!==key.device_ref)throw Error('HOST_WALLET_BINDING_FAILED');yes(enrolled.all_supported_wallets_confirmed);
   return Object.freeze({request_ref:q.request_ref,host_ref:q.host_ref,account_link_confirmed:true,distinct_hardware_key_verified:true,supported_wallet_permissions_confirmed:true});
  });}
 });
}
