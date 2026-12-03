import {guardDevicePorts,checkedDevicePort,publicDataJson,publicDataSnapshot,publicDataRows} from './device-operation-guard.mjs';
import {publicDeviceSession,publicSharedDevices} from './public-device-records.mjs';
import {createSharedDeviceRevocation} from './shared-device-revocation.mjs';
// Public, distinct-account shared-custody proposals. A QR is NOT consent,
// account recovery evidence, wallet ownership or authority to move funds.
const fields=['protocol','request_ref','proposer_account_ref','proposer_device_ref','wallet_ref','network','profile','withdrawal_threshold','recovery_scope','nonce','created_at','expires_at'];
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
function publicRecord(value,names,error){
 try{return publicDataSnapshot(value,names);}catch{throw Error(error);}
}
function publicPair(value,project){
 let rows;try{rows=publicDataRows(value);}catch{throw Error('PUBLIC_SHARED_COMPLETION_FIELDS_REQUIRED');}
 if(rows.length!==2)throw Error('PUBLIC_SHARED_COMPLETION_FIELDS_REQUIRED');
 return Object.freeze(rows.map(project));
}
// Only the named nested containers may remain as references, and they are
// projected immediately below before any await or provider forwarding.
function nestedRecord(value,required,optional=[]){
 if(!value||typeof value!=='object'||Object.getPrototypeOf(value)!==Object.prototype)throw Error();
 const descriptors=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(descriptors);
 if(required.some(k=>!Object.hasOwn(descriptors,k))||keys.some(k=>typeof k!=='string'||![...required,...optional].includes(k)))throw Error();
 return Object.freeze(Object.fromEntries(keys.map(k=>{const d=descriptors[k];if(!Object.hasOwn(d,'value'))throw Error();return [k,d.value];})));
}
function publicCompletion(value){
 const names=['request_ref','original_wallet_ref','shared_wallet_ref','account_refs','withdrawal_threshold','recovery_scope','profile','network','participants','both_accounts_approved','both_device_keys_verified','contract_finality_verified','account_recovery_relationship_committed','independent_recovery_policy_verified','two_approval_withdrawals_enforced'];
 try{value=nestedRecord(value,names,['migration_explicitly_approved_by_both']);}
 catch{throw Error('PUBLIC_SHARED_COMPLETION_FIELDS_REQUIRED');}
 if(Object.hasOwn(value,'migration_explicitly_approved_by_both'))names.push('migration_explicitly_approved_by_both');
 const account_refs=publicPair(value.account_refs,v=>{if(!hex(v))throw Error('PUBLIC_SHARED_COMPLETION_FIELDS_REQUIRED');return v;});
 const participants=publicPair(value.participants,v=>publicRecord(v,['account_ref','administrative_key_fingerprint','device_ref','recovery_key_fingerprint'],'PUBLIC_SHARED_PARTICIPANT_FIELDS_REQUIRED'));
 const scalars=Object.fromEntries(names.filter(k=>!['account_refs','participants'].includes(k)).map(k=>[k,value[k]]));
 return Object.freeze({...publicRecord(scalars,Object.keys(scalars),'PUBLIC_SHARED_COMPLETION_FIELDS_REQUIRED'),account_refs,participants});
}

export function parseSharedCustodyRequest(text,now=Date.now()){
 if(!Number.isSafeInteger(now)||now<0||typeof text!=='string'||new TextEncoder().encode(text).length>2048)throw Error('INVALID_SHARED_CUSTODY_PROPOSAL');
 let p;try{p=JSON.parse(text);}catch{throw Error('INVALID_SHARED_CUSTODY_PROPOSAL');}
 const keys=[...text.matchAll(/"((?:\\.|[^"\\])*)"\s*:/g)].map(m=>JSON.parse(`"${m[1]}"`));
 if(!p||Array.isArray(p)||keys.length!==fields.length||new Set(keys).size!==fields.length||Object.keys(p).length!==fields.length||fields.some(k=>!Object.hasOwn(p,k))||p.protocol!=='imortal-shared-custody-proposal-v1'||p.profile!=='shared-custody-wallet-v1'||p.withdrawal_threshold!==2||p.recovery_scope!=='account-and-wallet')throw Error('INVALID_SHARED_CUSTODY_POLICY');
 for(const k of ['request_ref','proposer_account_ref','proposer_device_ref','wallet_ref','nonce'])if(!hex(p[k]))throw Error('INVALID_SHARED_CUSTODY_REFERENCE');
 if(typeof p.network!=='string'||!/^[a-z0-9-]{1,64}$/.test(p.network)||!Number.isSafeInteger(p.created_at)||!Number.isSafeInteger(p.expires_at)||p.created_at<0||p.created_at>now+30000||p.expires_at<=now||p.expires_at<=p.created_at||p.expires_at-p.created_at>300000)throw Error('EXPIRED_SHARED_CUSTODY_PROPOSAL');
 return Object.freeze(Object.fromEntries(fields.map(k=>[k,p[k]])));
}
export function snapshotSharedCustodyRequest(value,now=Date.now()){
 return parseSharedCustodyRequest(publicDataJson(value,fields),now);
}
export function drawSharedCustodyRequest(canvas,p,encoder){
 const text=publicDataJson(snapshotSharedCustodyRequest(p),fields);if(typeof encoder!=='function')throw Error('QR_ENCODER_REQUIRED');const qr=encoder(0,'M');qr.addData(text,'Byte');qr.make();const n=qr.getModuleCount(),scale=6,quiet=4;canvas.width=canvas.height=(n+quiet*2)*scale;const c=canvas.getContext('2d');c.fillStyle='#fff';c.fillRect(0,0,canvas.width,canvas.height);c.fillStyle='#000';for(let y=0;y<n;y++)for(let x=0;x<n;x++)if(qr.isDark(y,x))c.fillRect((x+quiet)*scale,(y+quiet)*scale,scale,scale);
}
// Native services implement bilateral approval, per-device key generation,
// anchored relationship state and independently finalized contract enrollment.
// These methods are never installed through browser globals/capability flags.
export function createSharedCustodyLinking({native,authority,wallets=null,clock=Date.now}){
 const ports=guardDevicePorts({native,authority,wallets:wallets??{}});
 ({native,authority,wallets}=ports);
 const requireMethods=(p,names)=>{for(const n of names)if(typeof p?.[n]!=='function')throw Error('PROTECTED_SHARED_CUSTODY_SERVICE_REQUIRED');};
 const yes=v=>{if(v!==true)throw Error('VERIFIED_SHARED_CUSTODY_EVIDENCE_REQUIRED');};
 let busy=false;
 async function run(signal,fn){if(busy)throw Error('SHARED_CUSTODY_OPERATION_IN_PROGRESS');busy=true;try{signal?.throwIfAborted();return await fn(()=>signal?.throwIfAborted());}finally{busy=false;}}
 async function session(signal,check){requireMethods(authority,['authenticate']);const s=await checkedDevicePort(authority,check).authenticate({signal});check();return publicDeviceSession(s);}
 async function currentSession(s,signal,check){const fresh=await session(signal,check);check();if(fresh.account_ref!==s.account_ref||fresh.device_ref!==s.device_ref||fresh.key_fingerprint!==s.key_fingerprint||fresh.authorization_epoch!==s.authorization_epoch)throw Error('CURRENT_SHARED_DEVICE_SESSION_REQUIRED');}
 async function finish(q,s,ticket,signal,check){
  requireMethods(native,['completeSharedCustodyDevice']);requireMethods(authority,['waitSharedCustodyCompletion']);
  // Native operation must independently verify BOTH exact-account approvals,
  // then create only this device's fresh administrative/recovery keys locally.
  snapshotSharedCustodyRequest(q,clock());await currentSession(s,signal,check);check();
  let local=await checkedDevicePort(native,check).completeSharedCustodyDevice(q,ticket,{signal});check();
  local=publicRecord(local,['request_ref','account_ref','device_ref','administrative_key_fingerprint','recovery_key_fingerprint','both_accounts_approved','local_hardware_keys_verified','private_keys_remain_local','created_after_bilateral_approval'],'PUBLIC_SHARED_DEVICE_FIELDS_REQUIRED');
  if(local?.request_ref!==q.request_ref||local?.account_ref!==s.account_ref||local?.device_ref!==s.device_ref||!hex(local?.administrative_key_fingerprint)||!hex(local?.recovery_key_fingerprint)||local.administrative_key_fingerprint===local.recovery_key_fingerprint||local.administrative_key_fingerprint===s.key_fingerprint||local.recovery_key_fingerprint===s.key_fingerprint)throw Error('LOCAL_SHARED_KEY_BINDING_FAILED');
  for(const k of ['both_accounts_approved','local_hardware_keys_verified','private_keys_remain_local','created_after_bilateral_approval'])yes(local[k]);
  snapshotSharedCustodyRequest(q,clock());await currentSession(s,signal,check);check();
  let result=await checkedDevicePort(authority,check).waitSharedCustodyCompletion(q,local,{signal});check();result=publicCompletion(result);await currentSession(s,signal,check);check();
  if(result?.request_ref!==q.request_ref||result?.original_wallet_ref!==q.wallet_ref||!hex(result?.shared_wallet_ref)||!Array.isArray(result?.account_refs)||result.account_refs.length!==2||new Set(result.account_refs).size!==2||!result.account_refs.every(hex)||!result.account_refs.includes(q.proposer_account_ref)||!result.account_refs.includes(s.account_ref)||(ticket.peer&&!result.account_refs.includes(ticket.peer.account_ref))||result.withdrawal_threshold!==2||result.recovery_scope!=='account-and-wallet'||result.profile!=='shared-custody-wallet-v1'||result.network!==q.network)throw Error('SHARED_CUSTODY_COMPLETION_BINDING_FAILED');
  if(!Array.isArray(result.participants)||result.participants.length!==2)throw Error('SHARED_PARTICIPANTS_REQUIRED');
  const roleKeys=new Set(),devices=new Set(),accounts=new Set();let self=false;
  for(const p of result.participants){if(!p||Object.keys(p).sort().join(',')!=='account_ref,administrative_key_fingerprint,device_ref,recovery_key_fingerprint'||![p.account_ref,p.device_ref,p.administrative_key_fingerprint,p.recovery_key_fingerprint].every(hex)||accounts.has(p.account_ref)||devices.has(p.device_ref))throw Error('DISTINCT_SHARED_PARTICIPANTS_REQUIRED');accounts.add(p.account_ref);devices.add(p.device_ref);for(const fp of [p.administrative_key_fingerprint,p.recovery_key_fingerprint]){if(roleKeys.has(fp))throw Error('DISTINCT_SHARED_ROLE_KEYS_REQUIRED');roleKeys.add(fp);}if(p.account_ref===s.account_ref&&p.device_ref===s.device_ref&&p.administrative_key_fingerprint===local.administrative_key_fingerprint&&p.recovery_key_fingerprint===local.recovery_key_fingerprint)self=true;}
  if(!self||!result.account_refs.every(ref=>accounts.has(ref)))throw Error('SHARED_LOCAL_PARTICIPANT_BINDING_FAILED');
  for(const k of ['both_accounts_approved','both_device_keys_verified','contract_finality_verified','account_recovery_relationship_committed','independent_recovery_policy_verified','two_approval_withdrawals_enforced'])yes(result[k]);
  if(result.shared_wallet_ref!==q.wallet_ref)yes(result.migration_explicitly_approved_by_both);
  return Object.freeze({request_ref:q.request_ref,shared_wallet_ref:result.shared_wallet_ref,shared_custody_confirmed:true,withdrawal_threshold:2,account_and_wallet_recovery_enrolled:true});
 }
 return ports.serialize({
  ...createSharedDeviceRevocation({native,authority,wallets}),
  listSharedDevices({signal}={}){return run(signal,async check=>{
   requireMethods(authority,['listSharedDevices']);const s=await session(signal,check);check();
   let result=await checkedDevicePort(authority,check).listSharedDevices(s,{signal});check();
   try{result=nestedRecord(result,['account_ref','devices']);}catch{throw Error('VERIFIED_SHARED_DEVICE_LIST_REQUIRED');}
   if(result.account_ref!==s.account_ref)throw Error('VERIFIED_SHARED_DEVICE_LIST_REQUIRED');
   const rows=publicSharedDevices(result.devices);
   const fresh=await session(signal,check);check();if(fresh.account_ref!==s.account_ref||fresh.device_ref!==s.device_ref||fresh.key_fingerprint!==s.key_fingerprint||fresh.authorization_epoch!==s.authorization_epoch)throw Error('CURRENT_SHARED_DEVICE_SESSION_REQUIRED');
   return Object.freeze(rows);
  });},
  createSharedCustodyRequest({signal}={}){return run(signal,async check=>{requireMethods(authority,['createSharedCustodyProposal']);const s=await session(signal,check);check();const q=snapshotSharedCustodyRequest(await checkedDevicePort(authority,check).createSharedCustodyProposal(s,{withdrawal_threshold:2,recovery_scope:'account-and-wallet',signal}),clock());check();if(q.proposer_account_ref!==s.account_ref||q.proposer_device_ref!==s.device_ref)throw Error('SHARED_PROPOSER_BINDING_FAILED');await currentSession(s,signal,check);check();return q;});},
  completeSharedCustodyHost(input,{signal}={}){return run(signal,async check=>{requireMethods(authority,['awaitSharedCustodyPeer']);requireMethods(native,['approve']);const q=snapshotSharedCustodyRequest(input,clock()),s=await session(signal,check);check();if(s.account_ref!==q.proposer_account_ref||s.device_ref!==q.proposer_device_ref)throw Error('SHARED_PROPOSER_BINDING_FAILED');let peer=await checkedDevicePort(authority,check).awaitSharedCustodyPeer(s,q,{signal});check();peer=publicRecord(peer,['request_ref','account_ref','device_ref'],'DISTINCT_SHARED_ACCOUNT_REQUIRED');if(peer?.request_ref!==q.request_ref||!hex(peer?.account_ref)||!hex(peer?.device_ref)||peer.account_ref===s.account_ref||peer.device_ref===s.device_ref)throw Error('DISTINCT_SHARED_ACCOUNT_REQUIRED');snapshotSharedCustodyRequest(q,clock());const proof=await checkedDevicePort(native,check).approve({session:s,action:'confirm-shared-custody-peer',target:Object.freeze({proposal:q,peer}),signal});check();if(!proof)throw Error('SHARED_CUSTODY_CONSENT_REQUIRED');return finish(q,s,Object.freeze({peer,proof}),signal,check);});},
  joinSharedCustodyRequest(input,{signal}={}){return run(signal,async check=>{requireMethods(authority,['verifySharedCustodyProposal','joinSharedCustodyProposal']);requireMethods(native,['approve']);const q=snapshotSharedCustodyRequest(input,clock()),s=await session(signal,check);check();if(s.account_ref===q.proposer_account_ref||s.device_ref===q.proposer_device_ref)throw Error('DISTINCT_SHARED_ACCOUNT_REQUIRED');const verified=publicRecord(await checkedDevicePort(authority,check).verifySharedCustodyProposal(s,q,{signal}),['current_proposer_verified','request_ref'],'PUBLIC_SHARED_PROPOSAL_FIELDS_REQUIRED');check();yes(verified?.current_proposer_verified);if(verified?.request_ref!==q.request_ref)throw Error('SHARED_PROPOSAL_BINDING_FAILED');const proof=await checkedDevicePort(native,check).approve({session:s,action:'join-shared-custody',target:q,signal});check();if(!proof)throw Error('SHARED_CUSTODY_CONSENT_REQUIRED');snapshotSharedCustodyRequest(q,clock());await currentSession(s,signal,check);check();let ticket=await checkedDevicePort(authority,check).joinSharedCustodyProposal(s,q,proof,{signal});check();ticket=publicRecord(ticket,['request_ref','account_ref'],'SHARED_JOIN_BINDING_FAILED');if(ticket?.request_ref!==q.request_ref||ticket?.account_ref!==s.account_ref)throw Error('SHARED_JOIN_BINDING_FAILED');return finish(q,s,ticket,signal,check);});}
 });
}
