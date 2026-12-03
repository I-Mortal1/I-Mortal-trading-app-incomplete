import {pinDataMethods,publicDataSnapshot,publicDataRows} from './device-operation-guard.mjs';
// UI state only. Inject ONLY a reviewed native/TEE transport at composition time.
// No browser global, capability GET, DOM event or stored flag authenticates a device.
const ref=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
function publicResult(value,keys){
 try{
  if(!value||typeof value!=='object'||Object.getPrototypeOf(value)!==Object.prototype)throw Error();
  const descriptors=Object.getOwnPropertyDescriptors(value),names=Reflect.ownKeys(descriptors);
  if(names.length!==keys.length||names.some(k=>typeof k!=='string'||!keys.includes(k)))throw Error();
  return Object.freeze(Object.fromEntries(names.map(key=>{
   const descriptor=descriptors[key];if(!Object.hasOwn(descriptor,'value'))throw Error();
   const item=descriptor.value;
   // The challenge is an opaque native handle. Preserve its identity without
   // inspecting, cloning, freezing or serializing any of its contents.
   if(key==='challenge'?item===null||typeof item!=='object':!['string','number','boolean'].includes(typeof item))throw Error();
   return [key,item];
  })));
 }catch{throw Error('PUBLIC_LINKED_RESULT_REQUIRED');}
}
function publicDevices(value){
 let rows;try{rows=publicDataRows(value);}catch{throw Error('PUBLIC_LINKED_LIST_REQUIRED');}
 const seen=new Set(),copy=[];
 for(const row of rows){
  let d;try{d=publicDataSnapshot(row,['device_ref','label','platform','status','wallet_permission','is_current']);}catch{throw Error('PUBLIC_LINKED_DEVICE_REQUIRED');}
  if(!ref(d.device_ref)||seen.has(d.device_ref)||
     typeof d.label!=='string'||d.label.length<1||d.label.length>80||!['Windows','Linux','Android','iOS','macOS'].includes(d.platform)||
     !['active','revoked'].includes(d.status)||!['confirmed','pending','revoked','not-enrolled'].includes(d.wallet_permission)||typeof d.is_current!=='boolean')throw Error('PUBLIC_LINKED_DEVICE_REQUIRED');
  seen.add(d.device_ref);copy.push(Object.freeze({device_ref:d.device_ref,label:d.label,platform:d.platform,status:d.status,wallet_permission:d.wallet_permission,is_current:d.is_current}));
 }
 return Object.freeze(copy);
}
export function createLinkedDeviceAccess(transport,onChange=()=>{}){
 let epoch=0,busy=false,session=null,devices=[],phase='unverified',message='Protected native device verification is not connected.',selected=null,purpose='recovery',activeAbort=null,pendingDevice=null,pendingChallenge=null;
 const binding=pinDataMethods(transport,['authenticateDevice','verifyLinkedDevice','sendRecoveryLoginCode','completeRecoveryLogin','verifySession','listLinkedDevices','revokeLinkedDevice','removeRevokedDevice','beginRecovery']);
 const available=binding!==null,pinned=binding?.methods??null;
 const current=()=>available&&binding.current();
 const emit=()=>onChange(Object.freeze({available:current(),busy,phase,message,selected,devices:Object.freeze(devices.map(d=>Object.freeze({...d}))),authenticated:session!==null,purpose}));
 async function run(operation){if(busy)return;busy=true;const n=++epoch,abort=new AbortController();activeAbort=abort;emit();let timer;
  try{await Promise.race([operation(n,abort.signal),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('NATIVE_TIMEOUT')),30000);})]);}
  catch{if(n===epoch){epoch++;abort.abort();session=null;pendingDevice=null;pendingChallenge=null;devices=[];selected=null;phase='unverified';busy=false;message='Protected verification could not be completed. No account or wallet access was granted. Check current device status before retrying an uncertain change.';emit();}}
  finally{clearTimeout(timer);if(activeAbort===abort)activeAbort=null;if(n===epoch){busy=false;emit();}}}

 // Awaiting a verifier yields again before its caller resumes. Recheck at the
 // dispatch/update site so reset in that microtask gap cannot invoke a provider.
 function assertCurrent(n){if(n!==epoch||!current())throw Error();}
 async function authorized(n){if(n!==epoch||!current()||session===null)throw Error();
  if(await pinned.verifySession.call(transport,session,purpose)!==true||n!==epoch||!current())throw Error();}
 async function linked(n){if(n!==epoch||!current()||purpose!=='recovery'||pendingDevice===null)throw Error();
  if(await pinned.verifyLinkedDevice.call(transport,pendingDevice)!==true||n!==epoch||!current())throw Error();}
 return Object.freeze({
  start(requestedPurpose='recovery'){return run(async (n,signal)=>{
   if(!['recovery','management'].includes(requestedPurpose))throw Error();purpose=requestedPurpose;session=null;pendingDevice=null;pendingChallenge=null;devices=[];selected=null;phase='checking';message='Looking for this device’s registered key and requesting secure device approval…';emit();
   if(!current())throw Error();const receipt=await pinned.authenticateDevice.call(transport,{purpose,signal});
   if(n!==epoch)return;
   // Opaque receipt stays in this closure. Native service verifies fresh possession,
   // active non-owner membership, channel, account epoch and recovery-only scope.
   if(receipt===null||typeof receipt!=='object')throw Error();
   if(purpose==='recovery'){
    pendingDevice=receipt;await linked(n);assertCurrent(n);phase='device-ready';message='Linked device verified. Enter your registered email to receive a 6-digit code. You are not signed in yet.';return;
   }
   session=receipt;await authorized(n);assertCurrent(n);
   phase='authenticated';message=purpose==='recovery'?'Linked device verified for recovery only. Your wallet is not unlocked.':'Device verified for account device management.';
  });},
  sendCode(email){return run(async(n,signal)=>{
   if(!['device-ready','email-code'].includes(phase)||typeof email!=='string'||email.length>254||!/^\S+@[^\s@]+\.[^\s@]+$/.test(email))throw Error();
   await linked(n);assertCurrent(n);const result=publicResult(await pinned.sendRecoveryLoginCode.call(transport,pendingDevice,{email,signal}),['challenge','code_length']);await linked(n);assertCurrent(n);
   if(result.code_length!==6)throw Error();
   pendingChallenge=result.challenge;phase='email-code';message='If this email matches your linked account, a 6-digit code has been sent. Enter it here before recovery login.';
  });},
  verifyCode(code){return run(async(n,signal)=>{
   if(phase!=='email-code'||pendingChallenge===null||typeof code!=='string'||!/^\d{6}$/.test(code))throw Error();
   await linked(n);assertCurrent(n);const receipt=await pinned.completeRecoveryLogin.call(transport,pendingDevice,pendingChallenge,{code,signal});await linked(n);assertCurrent(n);
   if(receipt===null||typeof receipt!=='object')throw Error();session=receipt;await authorized(n);assertCurrent(n);
   pendingDevice=null;pendingChallenge=null;phase='authenticated';message='Email and this linked device verified together. Recovery access only; your wallet remains locked.';
  });},
  loadDevices(){return run(async (n,signal)=>{if(purpose!=='management')throw Error();await authorized(n);assertCurrent(n);const result=publicDevices(await pinned.listLinkedDevices.call(transport,session,{signal}));await authorized(n);assertCurrent(n);
   devices=result;message='Device status verified by the protected account service.';
  });},
  select(deviceRef){if(!busy&&session&&devices.some(d=>d.device_ref===deviceRef)){selected=deviceRef;emit();}},
  cancelSelection(){selected=null;emit();},
  revokeSelected(){return run(async (n,signal)=>{if(purpose!=='management')throw Error();await authorized(n);assertCurrent(n);const device=devices.find(d=>d.device_ref===selected&&d.status==='active');if(!device)throw Error();
   const result=publicResult(await pinned.revokeLinkedDevice.call(transport,session,device.device_ref,{signal}),['device_ref','account_revoked','wallet_permission']);assertCurrent(n);
   if(result.device_ref!==device.device_ref||result.account_revoked!==true||!['pending','revoked','not-enrolled'].includes(result.wallet_permission))throw Error();
   // A successful revocation increments the account epoch. The initiating
   // session is therefore stale too; never keep using it to report authority.
   session=null;pendingDevice=null;pendingChallenge=null;devices=[];selected=null;phase='unverified';
   message='Revocation result received. Verify this device again to confirm the current account and wallet permission status. On-chain revocation may still be pending.';
  });},
  removeSelected(){return run(async (n,signal)=>{if(purpose!=='management')throw Error();await authorized(n);assertCurrent(n);const device=devices.find(d=>d.device_ref===selected&&d.status==='revoked'&&['revoked','not-enrolled'].includes(d.wallet_permission));if(!device)throw Error();
   const result=publicResult(await pinned.removeRevokedDevice.call(transport,session,device.device_ref,{signal}),['device_ref','record_removed']);await authorized(n);assertCurrent(n);
   if(result.device_ref!==device.device_ref||result.record_removed!==true)throw Error();
   devices=devices.filter(d=>d!==device);selected=null;message='Device removed from your list. Protected revocation records remain retained.';
  });},
  beginRecovery(){return run(async (n,signal)=>{if(purpose!=='recovery'||phase!=='authenticated')throw Error();await authorized(n);assertCurrent(n);const result=publicResult(await pinned.beginRecovery.call(transport,session,{signal}),['protocol','state']);await authorized(n);assertCurrent(n);
   if(result.protocol!=='imortal-protected-recovery-progress-v1'||!['pending','waiting','completion-required'].includes(result.state))throw Error();
   phase=result.state;message='Protected recovery is in progress. Follow the verified email steps and security delay. Funds remain locked.';
  });},
  reset(){activeAbort?.abort();epoch++;busy=false;session=null;pendingDevice=null;pendingChallenge=null;devices=[];selected=null;phase='unverified';message='Protected native device verification is required.';emit();},
  refresh:emit
 });
}
