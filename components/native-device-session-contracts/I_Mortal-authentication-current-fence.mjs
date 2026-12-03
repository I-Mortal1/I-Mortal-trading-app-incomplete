import {AuthenticationRequestReplayCoordinator} from './I_Mortal-authentication-request-replay.mjs';
import {reviewAuthenticationBinding} from './I_Mortal-authentication-binding-review.mjs';
import {checkAuthenticationSnapshotSignatures} from './I_Mortal-authentication-snapshot-signatures.mjs';

// I_Mortal trusted-host source only. readCurrent is a fixed typed public-data
// transport, never a model/UI port, URL resolver or arbitrary signing callback.
const fail=()=>{throw new Error('AUTHENTICATION_CURRENT_FENCE_DENIED');};
const sizeOf=Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype),'byteLength').get;
const setBytes=Uint8Array.prototype.set;
const consume=AuthenticationRequestReplayCoordinator.prototype.consume;
const encoder=new TextEncoder();
const text=bytes=>new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
const copy=(input,max=4096)=>{
 if(!(input instanceof Uint8Array))fail();const n=sizeOf.call(input);if(n<1||n>max)fail();
 const result=new Uint8Array(n);setBytes.call(result,input);return result;
};
const canonical=value=>JSON.stringify(Object.fromEntries(Object.entries(value).sort(([a],[b])=>a<b?-1:a>b?1:0)));
const digest=async bytes=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');
const nonce=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,'0')).join('');
const decode=value=>{
 if(typeof value!=='string'||!(/^[A-Za-z0-9_-]{2,5462}$/).test(value)||value.length%4===1)fail();
 const result=Uint8Array.from(atob(value.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-value.length%4)%4)),c=>c.charCodeAt(0));
 if(result.length>4096||btoa(String.fromCharCode(...result)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')!==value)fail();
 return result;
};
export class AuthenticationCurrentFence {
 #replay;#reader;#registry;#trust;#active=0;#maximum;
 constructor(replay,reader,registrySpki,trustSpki,maximumInflight=8){
  if(!Number.isSafeInteger(maximumInflight)||maximumInflight<1||maximumInflight>32)fail();
  if(!(replay instanceof AuthenticationRequestReplayCoordinator)||!reader||typeof reader.readCurrent!=='function')fail();
  this.#replay=replay;this.#reader=reader;this.#registry=copy(registrySpki,91);this.#trust=copy(trustSpki,91);
  if(this.#registry.length!==91||this.#trust.length!==91||this.#registry.every((v,i)=>v===this.#trust[i]))fail();
  this.#maximum=maximumInflight;
 }
 async complete(id,expectedDigest,candidateWire,snapshotWire,envelopeWire,signal){
  // No queue and no attempt consumption on capacity rejection. Native transport
  // cancellation/retirement remains required for providers that ignore abort.
  if(this.#active>=this.#maximum)fail();
  this.#active++;
  try{return await this.#completeAdmitted(id,expectedDigest,candidateWire,snapshotWire,envelopeWire,signal);}
  finally{this.#active--;}
 }
 async #completeAdmitted(id,expectedDigest,candidateWire,snapshotWire,envelopeWire,signal){
  const operation=new AbortController();let timer,detach=()=>{};
  let cancel;
  const cancelled=new Promise((_,reject)=>{cancel=()=>{operation.abort();reject(new Error('AUTHENTICATION_CURRENT_FENCE_DENIED'));};});
  // Observe rejection even if malformed setup fails before the first wait.
  cancelled.catch(()=>{});
  const stop=()=>{if(operation.signal.aborted)fail();};
  const wait=task=>Promise.race([task,cancelled]);
  try{
   if(signal!==undefined){
    const aborted=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get;
    if(aborted.call(signal))cancel();
    else{
     EventTarget.prototype.addEventListener.call(signal,'abort',cancel,{once:true});
     detach=()=>EventTarget.prototype.removeEventListener.call(signal,'abort',cancel);
    }
   }
   timer=setTimeout(cancel,5000);
   const started=performance.now();let inputs;
   try{inputs=[copy(candidateWire),copy(snapshotWire),copy(envelopeWire)];}catch{/* consume before denying response */}
   // Match native admission: an already-cancelled operation has no effects.
   // Once consumption starts, existing uncertain/terminal replay fencing applies.
   stop();
   const request=await wait(consume.call(this.#replay,id,expectedDigest));stop();if(!inputs)fail();
   const [candidate,snapshot,envelope]=inputs,review=await wait(reviewAuthenticationBinding(candidate,snapshot));stop();
   const original=JSON.parse(text(request)),candidateDigest=await wait(digest(candidate));stop();
   // Bind the consumed request BEFORE querying an external currentness service.
   // These comparisons do not authenticate the still-unverified snapshot.
   if(original.candidate_digest!==candidateDigest||original.authority_epoch!==review.snapshot.authority_epoch||
    original.platform!==review.snapshot.platform||Number(original.minimum_revision)>Number(review.snapshot.registry_revision))fail();
   const snapshotDigest=await wait(digest(snapshot)),used=new Set([original.nonce]);stop();
   const fresh=async()=>{
    stop();
    const challenge=nonce();if(challenge==='0'.repeat(64)||used.has(challenge))fail();used.add(challenge);
    const query=encoder.encode(canonical({...original,minimum_revision:review.snapshot.registry_revision,nonce:challenge}));
    const received=await wait(Promise.resolve().then(()=>{stop();return this.#reader.readCurrent(query.slice(),operation.signal);}));stop();
    const wire=copy(received,12288),raw=text(wire),response=JSON.parse(raw);
    if(!response||Array.isArray(response)||typeof response!=='object'||Object.keys(response).sort().join('|')!=='envelope|snapshot'||canonical(response)!==raw)fail();
    const currentSnapshot=decode(response.snapshot),currentEnvelope=decode(response.envelope);
    const checked=await wait(checkAuthenticationSnapshotSignatures(candidate,currentSnapshot,currentEnvelope,query,this.#registry,this.#trust));stop();
    if(await wait(digest(currentSnapshot))!==snapshotDigest)fail();stop();return checked;
   };
   const before=await fresh();
   const checked=await wait(checkAuthenticationSnapshotSignatures(candidate,snapshot,envelope,request,this.#registry,this.#trust));stop();
   const after=await fresh(),expiresAt=Math.min(before.expiresAt,checked.expiresAt,after.expiresAt),finished=performance.now();
   if(Math.floor(Date.now()/1000)>=expiresAt||!Number.isFinite(started)||!Number.isFinite(finished)||finished<started||finished-started>=5000)fail();
   return Object.freeze({kind:'fresh-snapshot-fenced-review-not-enrollment-authority',review:checked.review,expiresAt});
  }catch{fail();}
  finally{clearTimeout(timer);detach();operation.abort();}
 }
}
