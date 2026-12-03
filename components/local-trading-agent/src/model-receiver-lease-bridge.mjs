import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {performance} from 'node:perf_hooks';
const deny=()=>{throw Error('PROTECTED_MODEL_LEASE_REQUIRED');};
// Trusted host intrinsics captured before accepting any supplied signal. Never
// dispatch through instance properties/getters supplied by a caller or subclass.
const signalAborted=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get;
const eventAdd=EventTarget.prototype.addEventListener,eventRemove=EventTarget.prototype.removeEventListener;
function aborted(signal){try{return Reflect.apply(signalAborted,signal,[]);}catch{deny();}}
function listen(signal,operation,callback){Reflect.apply(operation,signal,['abort',callback,{once:true}]);}

const callerFields=['accountId','agentId','ownerDeviceId','sessionId'];
const opaque=()=>Object.freeze(Object.create(null));
const isOpaque=x=>x!==null&&typeof x==='object'&&!types.isProxy(x)&&Object.getPrototypeOf(x)===null&&Reflect.ownKeys(x).length===0&&Object.isFrozen(x);
function descriptors(x){
 if(!x||typeof x!=='object'||types.isProxy(x)||![Object.prototype,null].includes(Object.getPrototypeOf(x)))deny();
 return Object.getOwnPropertyDescriptors(x);
}
function fields(d,names){
 if(Reflect.ownKeys(d).length!==names.length||names.some(k=>!Object.hasOwn(d[k]??{},'value')||!d[k].enumerable))deny();
 return Object.fromEntries(names.map(k=>[k,d[k].value]));
}
const uuid=x=>typeof x==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(x);
const sha=x=>createHash('sha256').update(x).digest('hex');
function context(value){
 const x=fields(descriptors(value),['protocol','wireSha256','requestId']);
 if(x.protocol!=='imortal-model-channel-admission-v1'||typeof x.wireSha256!=='string'||!/^[a-f0-9]{64}$/.test(x.wireSha256)||!uuid(x.requestId))deny();
 return Object.freeze(x);
}
function caller(value){
 const x=fields(descriptors(value),callerFields);
 if(callerFields.some(k=>typeof x[k]!=='string'||!x[k]||x[k].length>256||/[\x00-\x20\x7f]/.test(x[k])))deny();
 return Object.freeze(x);
}
const sameCaller=(a,b)=>callerFields.every(k=>a[k]===b[k]);
// TRUSTED SERVICE COMPOSITION ONLY, never a model/worker/plugin capability.
// Ports must come from the independently admitted measured native host, not
// JSON receipts, user callbacks or a software "verified" label. Native capability
// bytes stay behind the driver's opaque binding; this module never receives them.
// This adapter does not implement/attest that native transport or account store.
export function createModelReceiverLeaseBridge(options){
 const optionFields=descriptors(options);
 const {admitNative,checkNative,authenticateNative,releaseNative,clock,signal=null}=fields(optionFields,['admitNative','checkNative','authenticateNative','releaseNative','clock',...(Object.hasOwn(optionFields,'signal')?['signal']:[])]);
 if([admitNative,checkNative,authenticateNative,releaseNative,clock].some(f=>typeof f!=='function'||types.isProxy(f)))deny();
 if(signal!==null){if(types.isProxy(signal))deny();aborted(signal);}
 const peers=new WeakMap(),sessions=new WeakMap(),bindings=new WeakSet(),retirements=new Set(),records=new Set();let active=0,waiting=0,pendingPorts=0,last=-1,lastTick=-1,retirementUncertain=false,closed=false;
 let rejectClosed;const ownerClosed=new Promise((_,reject)=>{rejectClosed=reject;});ownerClosed.catch(()=>{});
 const now=()=>{const n=clock(),tick=performance.now();if(!Number.isSafeInteger(n)||n<0||n<last||!Number.isFinite(tick)||tick<0||tick<lastTick)deny();last=n;lastTick=tick;return n;};
 // Bound caller waiting and unresolved native operations separately. A timeout
 // does not free an unresolved port's slot or pretend the native task stopped.
 async function waitNative(task,expiresAt,elapsedExpires){
  const remaining=Math.min(15000,expiresAt-now(),elapsedExpires-lastTick),endTick=lastTick+remaining;
  if(closed||retirementUncertain||!Number.isSafeInteger(expiresAt)||!Number.isFinite(elapsedExpires)||!Number.isFinite(remaining)||remaining<=0||pendingPorts>=32)deny();
  pendingPorts++;let timer;
  const operation=Promise.resolve().then(()=>{if(closed||retirementUncertain||now()>=expiresAt||lastTick>=endTick)deny();return task();}).then(value=>{pendingPorts--;return value;},error=>{pendingPorts--;throw error;});
  try{
   const value=await Promise.race([operation,ownerClosed,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('PROTECTED_MODEL_LEASE_REQUIRED')),remaining);})]);
   if(closed||retirementUncertain||now()>=expiresAt||lastTick>=endTick)deny();return value;
  }finally{clearTimeout(timer);}
 }
 // Unknown native retirement keeps its bounded slot reserved. A local flag or
 // failed cleanup must not permit an unbounded accumulation of live sidecars.
 const cleanup=b=>{const task=Promise.resolve().then(()=>releaseNative(b)).then(ok=>{if(ok===true)active--;else retirementUncertain=true;},()=>{retirementUncertain=true;}).finally(()=>retirements.delete(task));retirements.add(task);};
 // Local peer invalidation is synchronous; native retirement may need I/O.
 // Do not admit another native operation before positive retirement acknowledgement.
 // Bound the whole drain, including retirements added while awaiting a prior one.
 async function drainRetirements(){
  if(closed||retirementUncertain)deny();if(!retirements.size)return;
  const started=now(),endTick=lastTick+15000;
  let timer;
  try{
   await Promise.race([ownerClosed,(async()=>{while(retirements.size){await Promise.all([...retirements]);if(retirementUncertain)deny();}})(),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('PROTECTED_MODEL_LEASE_REQUIRED')),15000);})]);
   if(closed||retirementUncertain||now()>=started+15000||lastTick>=endTick)deny();
  }catch{retirementUncertain=true;deny();}
  finally{clearTimeout(timer);}
 }
 function retire(r){if(!r.alive)return;r.alive=false;records.delete(r);clearTimeout(r.timer);const b=r.binding;r.binding=null;r.caller=null;r.nativeSession=null;cleanup(b);}
 // Trusted owner signal only; no new method or cancellation authority is
 // exported to a model. Local closure is terminal, not proof of native reaping.
 function stop(){if(closed)return;closed=true;rejectClosed(Error('PROTECTED_MODEL_LEASE_REQUIRED'));if(signal!==null)listen(signal,eventRemove,stop);for(const r of records)retire(r);}
 function local(r){if(closed||retirementUncertain||!r.alive||now()>=r.expiresAt||lastTick>=r.elapsedExpires)deny();}
 function schedule(r){clearTimeout(r.timer);local(r);r.timer=setTimeout(()=>retire(r),Math.max(1,Math.min(r.expiresAt-last,r.elapsedExpires-lastTick)));}
 async function check(r){
  local(r);const raw=await waitNative(()=>{local(r);return checkNative(r.binding,r.context);},r.expiresAt,r.elapsedExpires);local(r);
  const x=fields(descriptors(raw),['accepted','expiresAt','wireSha256','requestId']);
  if(x.accepted!==true||x.wireSha256!==r.context.wireSha256||x.requestId!==r.context.requestId||!Number.isSafeInteger(x.expiresAt)||x.expiresAt<=now()||x.expiresAt>r.expiresAt)deny();
  if(x.expiresAt<r.expiresAt){r.elapsedExpires-=r.expiresAt-x.expiresAt;r.expiresAt=x.expiresAt;schedule(r);}
 }
 async function refresh(r){
  try{
   await check(r);local(r);
   const raw=await waitNative(()=>{local(r);return authenticateNative(r.binding,r.context);},r.expiresAt,r.elapsedExpires);local(r);
   const x=fields(descriptors(raw),['caller','session']),c=caller(x.caller);
   if(!isOpaque(x.session)||r.caller&&(!sameCaller(c,r.caller)||x.session!==r.nativeSession))deny();
   if(!r.caller){r.caller=c;r.nativeSession=x.session;}
   await check(r);local(r);return r;
  }catch{retire(r);deny();}
 }
 function get(map,key){if(!isOpaque(key))deny();const r=map.get(key);if(!r)deny();return r;}
 async function admitMessage(value){
  let r=null,binding=null,claimed=false,nativeStarted=false,queued=false;
  try{
   if(closed)deny();const c=context(value);if(waiting>=32)deny();waiting++;queued=true;await drainRetirements();const started=now(),startedTick=lastTick;if(closed||retirementUncertain||retirements.size||active>=32||pendingPorts>=32)deny();active++;nativeStarted=true;
   // Keep cleanup ownership after caller cancellation. The acquisition task
   // observes late bindings even when ownerClosed has already won the race.
   const d=await waitNative(()=>{
   const acquisition=Promise.resolve().then(()=>{if(closed||retirementUncertain||now()>=started+15000)deny();return admitNative(c);}).then(raw=>{
    const d=descriptors(raw),candidate=d.binding;
    // Never retire a binding owned by an earlier operation.
    if(!candidate||!Object.hasOwn(candidate,'value')||!candidate.enumerable||!isOpaque(candidate.value)||bindings.has(candidate.value))deny();
    binding=candidate.value;bindings.add(binding);claimed=true;
    if(closed||retirementUncertain){cleanup(binding);claimed=false;deny();}
    return d;
   });
   acquisition.catch(()=>{});
   return acquisition;
   },started+15000,startedTick+15000);
   const x=fields(d,['binding','wireSha256','requestId','expiresAt']);
   if(closed||x.wireSha256!==c.wireSha256||x.requestId!==c.requestId||!Number.isSafeInteger(x.expiresAt)||x.expiresAt<=now()||x.expiresAt>started+15000)deny();
   r={alive:true,binding,context:c,expiresAt:x.expiresAt,elapsedExpires:Math.min(startedTick+15000,startedTick+(x.expiresAt-started)),caller:null,nativeSession:null,timer:null};records.add(r);schedule(r);
   const peer=opaque(),session=opaque();r.session=session;peers.set(peer,r);sessions.set(session,r);
   await refresh(r);local(r);
   return Object.freeze({peer,wireSha256:c.wireSha256,expiresAt:r.expiresAt,release:()=>retire(r)});
  }catch{
   if(r)retire(r);else if(claimed)cleanup(binding);else if(nativeStarted)retirementUncertain=true;
   deny();
  }finally{if(queued)waiting--;}
 }
 async function authenticatePeer(peer){try{const r=await refresh(get(peers,peer));local(r);return Object.freeze({caller:r.caller,session:r.session});}catch{deny();}}
 async function verifyCurrentChannel(peer,claimedCaller,command){
  let r;
  try{
   r=get(peers,peer);const c=caller(claimedCaller),d=descriptors(command),x=fields(d,['protocol','request','requestDigest','requestId']);
   if(x.protocol!=='imortal-model-completion-command-v1'||typeof x.request!=='string'||Buffer.byteLength(x.request)>196608||x.requestDigest!==sha(x.request)||x.requestId!==r.context.requestId)deny();
   // Preserve canonical command field order: hashing a reconstructed/reordered
   // object would incorrectly reject the exact wire admitted by the native host.
   const copy=Object.create(null);for(const k of Reflect.ownKeys(d))copy[k]=d[k].value;
   const wire=JSON.stringify(copy);if(Buffer.byteLength(wire)>400000||sha(wire)!==r.context.wireSha256)deny();
   await refresh(r);if(!sameCaller(c,r.caller))deny();return true;
  }catch{if(r)retire(r);deny();}
 }
 async function authorizeSession(session){try{const r=await refresh(get(sessions,session));local(r);return true;}catch{deny();}}
 if(signal!==null){if(aborted(signal))stop();else listen(signal,eventAdd,stop);}
 return Object.freeze({admitMessage,authenticatePeer,verifyCurrentChannel,authorizeSession});
}
