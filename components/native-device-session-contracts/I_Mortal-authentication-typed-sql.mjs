import {describeAuthenticationRequest} from './I_Mortal-authentication-request-replay.mjs';
// I_Mortal native protected-broker client. No SQL text, DB handles, credentials,
// URL, environment or model callback is accepted by the public operation methods.
// Channel enrollment/authentication and TEE-side DB execution remain unimplemented.
const fail=()=>{throw new Error('AUTHENTICATION_SQL_BROKER_DENIED_OR_UNCERTAIN');};
const sizeOf=Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype),'byteLength').get;
const setBytes=Uint8Array.prototype.set;
const encoder=new TextEncoder();
const canonical=value=>JSON.stringify(Object.fromEntries(Object.entries(value).sort(([a],[b])=>a<b?-1:a>b?1:0)));
const hash=async bytes=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');
const hex=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const copy=(input,max)=>{if(!(input instanceof Uint8Array))fail();const n=sizeOf.call(input);if(n<1||n>max)fail();const bytes=new Uint8Array(n);setBytes.call(bytes,input);return bytes;};
const encode=bytes=>btoa(String.fromCharCode(...bytes)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const decode=value=>{
 if(typeof value!=='string'||!(/^[A-Za-z0-9_-]{2,5462}$/).test(value)||value.length%4===1)fail();
 const bytes=Uint8Array.from(atob(value.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-value.length%4)%4)),c=>c.charCodeAt(0));
 if(bytes.length>4096||encode(bytes)!==value)fail();return bytes;
};
export class NativeAuthenticationRequestSql {
 #channel;
 constructor(channel){if(!channel||typeof channel.invokeOnce!=='function')fail();this.#channel=channel;}
 async #exchange(operation,values){
  const controller=new AbortController();let timer;
  try{
   const nonce=Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,'0')).join('');
   if(nonce==='0'.repeat(64))fail();
   const request=encoder.encode(canonical({...values,nonce,operation,protocol:'imortal-authentication-request-sql-v2'}));
   const requestDigest=await hash(request);
   const timeout=new Promise((_,reject)=>{timer=setTimeout(()=>{controller.abort();reject(new Error('AUTHENTICATION_SQL_BROKER_DENIED_OR_UNCERTAIN'));},5000);});
   const received=await Promise.race([Promise.resolve().then(()=>this.#channel.invokeOnce(request.slice(),controller.signal)),timeout]);
   const bytes=copy(received,12288),text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes),response=JSON.parse(text);
   if(!response||Array.isArray(response)||typeof response!=='object'||canonical(response)!==text||
    response.protocol!=='imortal-authentication-request-sql-result-v2'||response.nonce!==nonce||response.operation!==operation||
    response.id!==values.id||response.request_digest!==requestDigest)fail();
   const base=['id','nonce','operation','protocol','request_digest','status'];
   const consumed=operation==='authentication-request.consume-v2'&&response.status==='consumed';
   const expected=consumed?[...base,'expires_at','request'].sort():base;
   if(Object.keys(response).sort().join('|')!==expected.join('|'))fail();
   return response;
  }catch{fail();}finally{clearTimeout(timer);controller.abort();}
 }
 async reserve(id,digest,expiresAt,requestWire){
  try{
   const now=Math.floor(Date.now()/1000);
   if(!hex(id)||!hex(digest)||!Number.isSafeInteger(expiresAt)||expiresAt<=now||expiresAt>now+60)fail();
   const record=await describeAuthenticationRequest(requestWire);if(record.id!==id||record.digest!==digest)fail();
   const response=await this.#exchange('authentication-request.reserve-v2',{digest,expires_at:String(expiresAt),id,request:encode(record.bytes)});
   if(response.status!=='inserted'&&response.status!=='denied')fail();return response.status==='inserted';
  }catch{fail();}
 }
 async consume(id){
  try{
   if(!hex(id))fail();const response=await this.#exchange('authentication-request.consume-v2',{id});
   if(response.status==='missing')return null;if(response.status!=='consumed'||typeof response.expires_at!=='string'||!(/^[1-9][0-9]{0,15}$/).test(response.expires_at))fail();
   const expiresAt=Number(response.expires_at);if(!Number.isSafeInteger(expiresAt))fail();
   const bytes=decode(response.request),record=await describeAuthenticationRequest(bytes);if(record.id!==id)fail();
   return {bytes:record.bytes.slice(),expiresAt}; // Public request DTO only.
  }catch{fail();}
 }
}
