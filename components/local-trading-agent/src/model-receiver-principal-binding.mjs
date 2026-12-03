import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {performance} from 'node:perf_hooks';
import {createBankrModelBroker} from './bankr-model-broker.mjs';
import {publicReply} from './public-native-reply.mjs';
const deny=()=>{throw Error('PROTECTED_MODEL_PRINCIPAL_REQUIRED');};
const ids=['accountId','agentId','ownerDeviceId','sessionId'];
const opaque=x=>x&&typeof x==='object'&&!types.isProxy(x)&&Object.getPrototypeOf(x)===null&&Reflect.ownKeys(x).length===0&&Object.isFrozen(x);
const sha=x=>createHash('sha256').update(x).digest('hex');
function properties(value){
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 return Object.getOwnPropertyDescriptors(value);
}
function fieldValues(d,names){
 if(Reflect.ownKeys(d).length!==names.length||names.some(k=>!Object.hasOwn(d[k]??{},'value')||!d[k].enumerable))deny();
 return Object.fromEntries(names.map(k=>[k,d[k].value]));
}
function fields(value,names){return fieldValues(properties(value),names);}
function identity(value){const c=fields(value,ids);if(ids.some(k=>typeof c[k]!=='string'||!c[k]||c[k].length>256||/[\x00-\x20\x7f]/.test(c[k])))deny();return Object.freeze(c);}
const same=(a,b)=>ids.every(k=>a[k]===b[k]);
function command(value){
 const x=fields(value,['protocol','request','requestDigest','requestId']);
 if(x.protocol!=='imortal-model-completion-command-v1'||typeof x.request!=='string'||Buffer.byteLength(x.request)>196608||x.requestDigest!==sha(x.request)||typeof x.requestId!=='string'||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(x.requestId))deny();
 const d=Object.getOwnPropertyDescriptors(value),copy=Object.create(null);for(const k of Reflect.ownKeys(d))copy[k]=d[k].value;
 return Object.freeze(copy);
}
// Trusted model-service/credential-broker composition ONLY. Never install this
// factory in an untrusted model worker. ResolveCredential stays private and may
// resolve ONLY the verified principal/provider/request under its current callback.
// No DevelopmentEmailAuthentication/browser/body identity fallback exists.
// Actual bridge trust, durable accounts, credential service and measured isolation
// are independent prerequisites, not established by passing callback fixtures.
export function createModelReceiverPrincipalBinding(options){
 const {bridge,resolveCredential,model,privacy,fetchImpl,clock}=fields(options,['bridge','resolveCredential','model','privacy','fetchImpl','clock']);
 const native=Object.freeze(fields(bridge,['admitMessage','authenticatePeer','verifyCurrentChannel','authorizeSession']));
 if([...Object.values(native),resolveCredential,fetchImpl,clock].some(f=>typeof f!=='function'||types.isProxy(f))||typeof model!=='string'||!model||model.length>256||!['private','zdr'].includes(privacy))deny();
 const peers=new WeakMap(),sessions=new WeakMap(),claimedPeers=new WeakSet();let last=-1,lastTick=-1,retirementUncertain=false;
 const now=()=>{let n,tick;try{n=clock();tick=performance.now();}catch{deny();}if(!Number.isSafeInteger(n)||n<0||n<last||!Number.isFinite(tick)||tick<0||tick<lastTick)deny();last=n;lastTick=tick;return n;};
 // Preserve the underlying adapter's synchronous local invalidation contract.
 // Native asynchronous retirement is tracked/acknowledged INSIDE that adapter;
 // do not hide throws or arbitrary async/nonvoid releases at this wrapper.
 function cleanupNative(release){try{const result=release();if(result!==undefined){retirementUncertain=true;if(types.isPromise(result))Promise.prototype.then.call(result,undefined,()=>{});}}catch{retirementUncertain=true;}return !retirementUncertain;}
 function retire(r){if(!r.active)return !retirementUncertain;r.active=false;clearTimeout(r.timer);r.command=null;r.caller=null;return cleanupNative(r.release);}
 function local(r){if(retirementUncertain||!r.active||now()>=r.expiresAt||lastTick>=r.elapsedExpires)deny();}
 function owned(map,key){if(!opaque(key))deny();const r=map.get(key);if(!r)deny();return r;}
 async function authenticate(r){
  local(r);const raw=await native.authenticatePeer(r.peer);local(r);const x=fields(raw,['caller','session']),c=identity(x.caller);
  if(!opaque(x.session)||r.session&&(r.session!==x.session||!same(r.caller,c)))deny();
  const other=sessions.get(x.session);if(other&&other!==r)deny();
  if(!r.session){r.session=x.session;r.caller=c;sessions.set(x.session,r);}
  return Object.freeze({caller:r.caller,session:r.session});
 }
 async function current(r){
  local(r);if(!r.command||!r.session)deny();await authenticate(r);local(r);
  if(await native.verifyCurrentChannel(r.peer,r.caller,r.command)!==true)deny();local(r);return true;
 }
 async function admitMessage(context){
  let r=null,cleanup=null,nativeStarted=false;
  try{
   if(retirementUncertain)deny();
   const c=fields(context,['protocol','wireSha256','requestId']);
   if(c.protocol!=='imortal-model-channel-admission-v1'||typeof c.wireSha256!=='string'||!/^[a-f0-9]{64}$/.test(c.wireSha256)||typeof c.requestId!=='string'||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(c.requestId))deny();
   const started=now(),startedTick=lastTick;nativeStarted=true;const raw=await native.admitMessage(Object.freeze(c)),d=properties(raw);
   // Claim only a unique opaque peer's own data-valued release before validating
   // unrelated fields. Never invoke accessors or release an earlier peer's lease.
   const peer=d.peer,release=d.release;
   if(!peer||!Object.hasOwn(peer,'value')||!peer.enumerable||!opaque(peer.value)||claimedPeers.has(peer.value))deny();
   if(!release||!Object.hasOwn(release,'value')||!release.enumerable||typeof release.value!=='function'||types.isProxy(release.value))deny();
   claimedPeers.add(peer.value);cleanup=release.value;
   const x=fieldValues(d,['peer','wireSha256','expiresAt','release']);
   if(!opaque(x.peer)||x.wireSha256!==c.wireSha256||!cleanup||!Number.isSafeInteger(x.expiresAt)||x.expiresAt<=now()||x.expiresAt>started+15000)deny();
   // No request body or caller identity is learned from an admission label.
   r={active:true,peer:x.peer,session:null,caller:null,command:null,used:false,executing:false,expiresAt:x.expiresAt,elapsedExpires:Math.min(startedTick+15000,startedTick+(x.expiresAt-started)),release:cleanup,timer:null};peers.set(x.peer,r);
   local(r);r.timer=setTimeout(()=>retire(r),Math.max(1,Math.min(r.expiresAt-last,r.elapsedExpires-lastTick)));
   return Object.freeze({peer:x.peer,wireSha256:x.wireSha256,expiresAt:x.expiresAt,release:()=>{if(!retire(r))deny();}});
  }catch{if(r)retire(r);else if(cleanup)cleanupNative(cleanup);else if(nativeStarted)retirementUncertain=true;deny();}
 }
 async function authenticatePeer(peer){let r;try{r=owned(peers,peer);return await authenticate(r);}catch{if(r)retire(r);deny();}}
 async function verifyCurrentChannel(peer,claimedCaller,value){
  let r;
  try{
   r=owned(peers,peer);local(r);if(!r.session)deny();const c=identity(claimedCaller),x=command(value);
   if(!same(c,r.caller)||r.command&&(r.command.requestId!==x.requestId||r.command.requestDigest!==x.requestDigest||r.command.request!==x.request))deny();
   // Verify the ORIGINAL object's canonical order against native frame hash;
   // then retain an immutable scalar snapshot for subsequent current checks.
   if(await native.verifyCurrentChannel(peer,c,value)!==true)deny();local(r);r.command=x;return true;
  }catch{if(r)retire(r);deny();}
 }
 async function completeModel(session,wire,authorize){
  let r;
  try{
   const candidate=owned(sessions,session);local(candidate);if(candidate.used)deny();r=candidate;
   if(!r.command||typeof wire!=='string'||wire!==r.command.request||sha(wire)!==r.command.requestDigest||typeof authorize!=='function'||types.isProxy(authorize))deny();
   r.used=true;r.executing=true;
   const credentialContext=Object.freeze({protocol:'imortal-model-credential-principal-v1',provider:'bankr',model,privacy,requestId:r.command.requestId,requestDigest:r.command.requestDigest});
   const authorized=async()=>{local(r);if(!r.executing)deny();await current(r);if(await authorize()!==true)deny();local(r);if(!r.executing)deny();return true;};
   await authorized();
   const broker=createBankrModelBroker({model,privacy,fetchImpl,
    authorizeSession:async actual=>{if(actual!==r.session||!r.executing)deny();return current(r);},
    resolveCredential:async actual=>{
     if(actual!==r.session||!r.executing)deny();await authorized();
     const principal=Object.freeze({...r.caller});const credential=await resolveCredential(principal,credentialContext,authorized);
     await authorized();return credential;
    }});
   const result=publicReply(await broker(session,wire,authorize));await authorized();return result;
  }catch{if(r)retire(r);deny();}
  finally{if(r)r.executing=false;}
 }
 return Object.freeze({admitMessage,authenticatePeer,verifyCurrentChannel,completeModel});
}
