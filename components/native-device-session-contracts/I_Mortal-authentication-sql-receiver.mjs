import {describeAuthenticationRequest} from './I_Mortal-authentication-request-replay.mjs';
// I_Mortal protocol dispatcher source, not an enrolled native receiver/factory.
// Admission/backend ports are trusted protected-runtime composition only; no
// implementation or listener grants access from UI, model, JSON flags or prompts.
const fail=()=>{throw new Error('AUTHENTICATION_SQL_RECEIVER_DENIED_OR_UNCERTAIN');};
const sizeOf=Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype),'byteLength').get;
const setBytes=Uint8Array.prototype.set;
const copy=(input,max)=>{if(!(input instanceof Uint8Array))fail();const n=sizeOf.call(input);if(n<1||n>max)fail();const bytes=new Uint8Array(n);setBytes.call(bytes,input);return bytes;};
const encoder=new TextEncoder();
const canonical=value=>JSON.stringify(Object.fromEntries(Object.entries(value).sort(([a],[b])=>a<b?-1:a>b?1:0)));
const hash=async bytes=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');
const hex=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const encode=bytes=>btoa(String.fromCharCode(...bytes)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const decode=value=>{
 if(typeof value!=='string'||!(/^[A-Za-z0-9_-]{2,5462}$/).test(value)||value.length%4===1)fail();
 const bytes=Uint8Array.from(atob(value.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-value.length%4)%4)),c=>c.charCodeAt(0));
 if(bytes.length>4096||encode(bytes)!==value)fail();return bytes;
};
class Operation {
 #request;
 constructor(value,digest,request,expiresAt){
  this.kind='unverified-authentication-sql-operation';this.operation=value.operation;this.id=value.id;this.nonce=value.nonce;
  this.operationDigest=digest;this.recordDigest=value.digest??null;this.expiresAt=expiresAt;
  this.#request=request?.slice()??null;Object.freeze(this);
 }
 get publicRequest(){return this.#request?.slice()??null;}
}
Object.freeze(Operation.prototype);
export async function parseAuthenticationSqlOperation(input){
 try{
  const bytes=copy(input,8192),text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes),value=JSON.parse(text);
  if(!value||Array.isArray(value)||typeof value!=='object')fail();
  const reserve=value.operation==='authentication-request.reserve-v2';
  const fields=reserve?['digest','expires_at','id','nonce','operation','protocol','request']:['id','nonce','operation','protocol'];
  if(Object.keys(value).sort().join('|')!==fields.join('|')||fields.some(key=>typeof value[key]!=='string')||canonical(value)!==text||
   value.protocol!=='imortal-authentication-request-sql-v2'||(!reserve&&value.operation!=='authentication-request.consume-v2')||
   !hex(value.id)||!hex(value.nonce)||value.nonce==='0'.repeat(64))fail();
  let request=null,expiry=null;
  if(reserve){
   if(!hex(value.digest)||!(/^[1-9][0-9]{0,15}$/).test(value.expires_at))fail();expiry=Number(value.expires_at);
   const now=Math.floor(Date.now()/1000);if(!Number.isSafeInteger(expiry)||expiry<=now||expiry>now+60)fail();
   const record=await describeAuthenticationRequest(decode(value.request));
   if(record.id!==value.id||record.digest!==value.digest)fail();request=record.bytes;
  }
  return new Operation(value,await hash(bytes),request,expiry);
 }catch{fail();}
}
export class AuthenticationSqlBrokerReceiver {
 #admission;#backend;#active=new Set();
 constructor(admission,backend){
  if(!admission||typeof admission.requireCurrent!=='function'||typeof admission.consumeNonce!=='function'||
   typeof admission.commitOutcome!=='function'||typeof admission.recordUncertain!=='function'||
   !backend||typeof backend.reserve!=='function'||typeof backend.consume!=='function')fail();
  this.#admission=admission;this.#backend=backend;
 }
 async handle(input,signal){
  const controller=new AbortController();let timer,detach=()=>{},cancel,op,attemptId,nonceAttempted=false,activeOwned=false;
  const aborted=new Promise((_,reject)=>{cancel=()=>{reject(new Error('AUTHENTICATION_SQL_RECEIVER_DENIED_OR_UNCERTAIN'));controller.abort();};});aborted.catch(()=>{});
  const wait=promise=>Promise.race([promise,aborted]);const stop=()=>{if(controller.signal.aborted)fail();};
  try{
   if(signal!==undefined){
    const getter=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get;
    if(getter.call(signal))cancel();else{EventTarget.prototype.addEventListener.call(signal,'abort',cancel,{once:true});detach=()=>EventTarget.prototype.removeEventListener.call(signal,'abort',cancel);}
   }
   timer=setTimeout(cancel,5000);
   op=await wait(parseAuthenticationSqlOperation(input));stop();
   attemptId=Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,'0')).join('');
   if(attemptId==='0'.repeat(64))fail();
   if(await wait(this.#admission.requireCurrent(op,controller.signal))!==undefined)fail();stop();
   // Logical in-flight guard only. Exact operation digest includes RPC nonce;
   // no global nonce tombstone or substitute for independent durable admission.
   if(this.#active.size>=32||this.#active.has(op.operationDigest))fail();
   this.#active.add(op.operationDigest);activeOwned=true;
   nonceAttempted=true;
   if(await wait(this.#admission.consumeNonce(op,attemptId,controller.signal))!==undefined)fail();stop();
   if(await wait(this.#admission.requireCurrent(op,controller.signal))!==undefined)fail();stop();
   const response={id:op.id,nonce:op.nonce,operation:op.operation,protocol:'imortal-authentication-request-sql-result-v2',request_digest:op.operationDigest};
   if(op.operation==='authentication-request.reserve-v2'){
    const now=Math.floor(Date.now()/1000);if(op.expiresAt<=now||op.expiresAt>now+60)fail();
    const inserted=await wait(this.#backend.reserve(op,controller.signal));stop();if(typeof inserted!=='boolean')fail();response.status=inserted?'inserted':'denied';
   }else{
    const row=await wait(this.#backend.consume(op,controller.signal));stop();
    if(row===null)response.status='missing';else{
     if(!row||typeof row!=='object'||![Object.prototype,null].includes(Object.getPrototypeOf(row)))fail();
     const descriptors=Object.getOwnPropertyDescriptors(row);
     if(Object.keys(descriptors).sort().join('|')!=='bytes|expiresAt'||!Object.hasOwn(descriptors.bytes,'value')||!Object.hasOwn(descriptors.expiresAt,'value'))fail();
     const expiresAt=descriptors.expiresAt.value;if(!Number.isSafeInteger(expiresAt)||expiresAt<=0)fail();
     const record=await wait(describeAuthenticationRequest(copy(descriptors.bytes.value,4096)));stop();if(record.id!==op.id)fail();
     response.status='consumed';response.expires_at=String(expiresAt);response.request=encode(record.bytes);
    }
   }
   if(await wait(this.#admission.requireCurrent(op,controller.signal))!==undefined)fail();stop();
   const result=encoder.encode(canonical(response)),resultDigest=await wait(hash(result));stop();
   if(await wait(this.#admission.commitOutcome(op,attemptId,resultDigest,controller.signal))!==undefined)fail();stop();
   if(await wait(this.#admission.requireCurrent(op,controller.signal))!==undefined)fail();stop();
   return result;
  }catch{
   if(nonceAttempted){
    const cleanup=new AbortController();let cleanupTimer;
    try{
     const timeout=new Promise((_,reject)=>{cleanupTimer=setTimeout(()=>{cleanup.abort();reject(new Error('UNCERTAIN_RECORD_TIMEOUT'));},1000);});
     await Promise.race([Promise.resolve().then(()=>this.#admission.recordUncertain(op,attemptId,cleanup.signal)),timeout]);
    }catch{/* no cleanup failure may authorize a retry/result */}
    finally{clearTimeout(cleanupTimer);cleanup.abort();}
   }
   fail();
  }finally{if(activeOwned)this.#active.delete(op.operationDigest);clearTimeout(timer);detach();controller.abort();}
 }
}
