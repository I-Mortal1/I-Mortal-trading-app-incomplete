import {createHash,randomBytes} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {types} from 'node:util';
import {publicToolData} from './llm-auth-boundary.mjs';

// I_Mortal local public-identity continuity, not authentication or revocation.
// Keep the original opaque session reference; never traverse its private fields.
export function pinModelCaller(caller){
 const deny=()=>{throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');};
 const read=()=>{
  if(!caller||typeof caller!=='object'||types.isProxy(caller)||![Object.prototype,null].includes(Object.getPrototypeOf(caller)))deny();
  const subject={};
  for(const name of ['accountId','sessionId']){
   const entry=Object.getOwnPropertyDescriptor(caller,name);
   if(!entry||!entry.enumerable||!Object.hasOwn(entry,'value')||typeof entry.value!=='string'||!entry.value||entry.value.length>160)deny();
   subject[name]=entry.value;
  }
  return subject;
 };
 let subject;try{subject=Object.freeze(read());}catch{deny();}
 let closed=false;
 return Object.freeze({subject,current(){
  try{if(closed)deny();const now=read();if(now.accountId!==subject.accountId||now.sessionId!==subject.sessionId)deny();}
  catch{closed=true;deny();}
 }});
}

// inspectConnection is a protected native composition port, never a browser
// option/model tool. Its native receiver must authenticate the channel and
// independently resolve provenance and current policy. Missing port denies.
export async function inspectModelContent(inspectConnection,caller,surface,value){
 await inspectModelContentWithExpiry(inspectConnection,caller,surface,value);
}

// The trusted broker can constrain reply release to the validated expiry.
export async function inspectModelContentWithExpiry(inspectConnection,caller,surface,value){
 try{
  if(typeof inspectConnection!=='function'||!['user','model','tool'].includes(surface))throw Error();
  const identity=pinModelCaller(caller),subject=identity.subject;
  const packet={protocol:'imortal-model-content-inspection-v1',subject,surface,nonce:randomBytes(32).toString('hex'),value:publicToolData(value)};
  const encoded=JSON.stringify(packet);
  if(Buffer.byteLength(encoded,'utf8')>32768)throw Error();
  const packetDigest=createHash('sha256').update(encoded).digest('hex');
  // I_Mortal local continuity only; protected-channel freshness is independent.
  // Promise timers alone cannot reject a callback that blocks the event loop.
  let timer;const started=Date.now(),startedTick=performance.now();let result;
  if(!Number.isSafeInteger(started)||started<0||!Number.isFinite(startedTick)||startedTick<0)throw Error();
  try{result=await Promise.race([Promise.resolve().then(()=>{identity.current();return inspectConnection(encoded);}),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error()),5000);})]);}finally{clearTimeout(timer);}
  result=publicToolData(result);
  const finished=Date.now(),finishedTick=performance.now();
  if(!Number.isSafeInteger(finished)||finished<started||finished-started>=5000||!Number.isFinite(finishedTick)||finishedTick<startedTick||finishedTick-startedTick>=5000)throw Error();
  if(!result||Object.keys(result).sort().join(',')!=='accepted,expiresAt,packetDigest,protocol'||result.protocol!==packet.protocol||result.packetDigest!==packetDigest||result.accepted!==true||!Number.isSafeInteger(result.expiresAt)||result.expiresAt<=finished||result.expiresAt>started+30000)throw Error();
  identity.current();
  return result.expiresAt;
 }catch{throw Error('PROTECTED_CONTENT_INSPECTION_REQUIRED');}
}
