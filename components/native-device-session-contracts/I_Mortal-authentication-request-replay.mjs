// I_Mortal trusted-host reference coordinator, NOT an LLM tool or production store.
// SQL/journal ports require independently accepted native composition. No provider
// implementation, listener, credentials, signer or process/file capability here.
const fail=()=>{throw new Error('AUTHENTICATION_REQUEST_REPLAY_DENIED_OR_UNCERTAIN');};
// Bound caller waiting only: an uncooperative provider still needs a native
// guardian. Uncertain cleanup never resets/refunds or authorizes another use.
const abandonBounded=async(journal,id)=>{
 let timer;
 try{
  await Promise.race([
   Promise.resolve().then(()=>journal.abandon(id)),
   new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('AUTHENTICATION_REQUEST_REPLAY_DENIED_OR_UNCERTAIN')),1000);})
  ]);
 }catch{/* Keep the fixed denial and suppress provider error details. */}
 finally{clearTimeout(timer);}
};
const fields=['audience','authority_epoch','candidate_digest','minimum_revision','nonce','platform','protocol','trust_epoch'];
const encoder=new TextEncoder();
const typedArrayPrototype=Object.getPrototypeOf(Uint8Array.prototype);
const lengthOf=Object.getOwnPropertyDescriptor(typedArrayPrototype,'byteLength').get;
const nameOf=Object.getOwnPropertyDescriptor(typedArrayPrototype,Symbol.toStringTag).get;
const bufferOf=Object.getOwnPropertyDescriptor(typedArrayPrototype,'buffer').get;
const ordinaryBufferLength=Object.getOwnPropertyDescriptor(ArrayBuffer.prototype,'byteLength').get;
const isView=ArrayBuffer.isView;
const setBytes=Uint8Array.prototype.set;
const sha=async bytes=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');
const copy=input=>{
 // Internal-slot checks do not traverse caller-controlled prototype chains or
 // read shadowed accessors. Shared memory cannot provide an exclusive snapshot.
 if(!isView(input)||nameOf.call(input)!=='Uint8Array')fail();
 ordinaryBufferLength.call(bufferOf.call(input));
 const n=lengthOf.call(input);if(n<1||n>4096)fail();
 const result=new Uint8Array(n);setBytes.call(result,input);return result;
};
const positive=value=>/^[1-9][0-9]{0,15}$/.test(value)&&Number.isSafeInteger(Number(value));
const snapshotSqlRow=row=>{
 if(!row||typeof row!=='object')fail();
 const prototype=Object.getPrototypeOf(row);
 if(prototype!==null&&prototype!==Object.prototype)fail();
 const descriptors=Object.getOwnPropertyDescriptors(row),keys=Reflect.ownKeys(descriptors);
 if(keys.length!==2||keys.some(key=>typeof key!=='string')||keys.sort().join('|')!=='bytes|expiresAt')fail();
 for(const key of keys){
  const field=descriptors[key];
  if(!Object.prototype.hasOwnProperty.call(field,'value')||field.enumerable!==true)fail();
 }
 const expiresAt=descriptors.expiresAt.value;
 if(!Number.isSafeInteger(expiresAt)||expiresAt<=0)fail();
 // Complete both snapshots before the first asynchronous digest/provider call.
 return {bytes:copy(descriptors.bytes.value),expiresAt};
};
export async function describeAuthenticationRequest(wire){
 try{
  const bytes=copy(wire),text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes),value=JSON.parse(text);
  if(!value||Array.isArray(value)||typeof value!=='object'||Object.keys(value).sort().join('|')!==fields.join('|')||
   fields.some(key=>typeof value[key]!=='string')||JSON.stringify(Object.fromEntries(fields.map(key=>[key,value[key]])))!==text||
   value.audience!=='imortal-authentication-registry'||value.protocol!=='imortal-authentication-registry-request-v2'||
   !positive(value.authority_epoch)||!positive(value.trust_epoch)||!positive(value.minimum_revision)||
   !/^[a-f0-9]{64}$/.test(value.candidate_digest)||!(/^[a-f0-9]{64}$/).test(value.nonce)||value.nonce==='0'.repeat(64)||
   !['windows','linux','android','ios','macos'].includes(value.platform))fail();
  return {id:await sha(encoder.encode('I-MORTAL:AUTHENTICATION-REQUEST-NONCE:V2\n'+value.nonce)),
   digest:await sha(bytes),bytes};
 }catch{fail();}
}

export class AuthenticationRequestReplayCoordinator {
 #sql;#journal;#lastTime=-1;
 constructor(sql,journal){this.#sql=sql;this.#journal=journal;}
 #now(){const now=Math.floor(Date.now()/1000);if(!Number.isSafeInteger(now)||now<0||now<this.#lastTime)fail();this.#lastTime=now;return now;}
 async reserve(requestWire,expiresAt){
  let id,ownsReservation=false;
  try{
   const record=await describeAuthenticationRequest(requestWire);id=record.id;
   const now=this.#now();if(!Number.isSafeInteger(expiresAt)||expiresAt<=now||expiresAt>now+60)fail();
   await this.#journal.check();await this.#journal.begin(id,record.digest,expiresAt);
   // A rejected duplicate must not abandon somebody else's pending attempt.
   // An uncertain Begin stays fenced by the journal, never adopted/retried here.
   ownsReservation=true;
   // Recheck at each effect boundary after awaited admission/storage work.
   await this.#journal.check();
   if(this.#now()>=expiresAt)fail();
   if(await this.#sql.reserve(id,record.digest,expiresAt,record.bytes.slice())!==true)fail();
   await this.#journal.check();
   if(this.#now()>=expiresAt)fail();
   await this.#journal.publish(id,record.digest);await this.#journal.check();
   if(this.#now()>=expiresAt)fail();
   return Object.freeze({kind:'pending-public-authentication-request-not-authority',id,digest:record.digest,expiresAt});
  }catch{
   if(ownsReservation)await abandonBounded(this.#journal,id);
   fail();
  }
 }
 async consume(id,expectedDigest){
  let mayOwnConsumption=false;
  try{
   if(typeof id!=='string'||!(/^[a-f0-9]{64}$/).test(id)||typeof expectedDigest!=='string'||!(/^[a-f0-9]{64}$/).test(expectedDigest))fail();
   this.#now();await this.#journal.check();
   // Atomic SQL transition burns the attempt, including wrong expected digests.
   mayOwnConsumption=true;
   const received=await this.#sql.consume(id);
   // A definitive non-winner must not abandon another call's journal transition.
   // A thrown/uncertain SQL result still requires fail-closed abandonment.
   if(received===null){mayOwnConsumption=false;fail();}
   const row=snapshotSqlRow(received);
   const expiresAt=row.expiresAt,record=await describeAuthenticationRequest(row.bytes);
   if(record.id!==id||!Number.isSafeInteger(expiresAt)||expiresAt<=0)fail();
   await this.#journal.consume(id,record.digest,expiresAt);await this.#journal.check();
   if(record.digest!==expectedDigest||this.#now()>=expiresAt)fail();
   return record.bytes.slice();
  }catch{
   if(mayOwnConsumption)await abandonBounded(this.#journal,id);
   fail();
  }
 }
}
