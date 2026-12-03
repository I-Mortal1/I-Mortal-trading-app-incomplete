import {reviewAuthenticationBinding} from './I_Mortal-authentication-binding-review.mjs';

// I_Mortal PUBLIC signature check, never enrollment, attestation or JIT authority.
// Public pins/request must come from separately accepted native composition.
const fail=()=>{throw new Error('AUTHENTICATION_SNAPSHOT_SIGNATURES_DENIED');};
const lengthOf=Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype),'byteLength').get;
const setBytes=Uint8Array.prototype.set;
const encoder=new TextEncoder();
const prefix='3059301306072a8648ce3d020106082a8648ce3d03010703420004';
const order=BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
const hex=bytes=>Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');
const digest=async bytes=>hex(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)));
const positive=value=>/^[1-9][0-9]{0,15}$/.test(value)&&Number.isSafeInteger(Number(value));
const copy=(value,max=4096)=>{
 if(!(value instanceof Uint8Array))fail();const size=lengthOf.call(value);
 if(size<1||size>max)fail();const result=new Uint8Array(size);setBytes.call(result,value);return result;
};
const canonical=(value,fields)=>JSON.stringify(Object.fromEntries(fields.map(key=>[key,value[key]])));
const parse=(wire,fields)=>{
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(wire),value=JSON.parse(text);
 if(!value||Array.isArray(value)||typeof value!=='object'||Object.keys(value).sort().join('|')!==fields.join('|')||
  fields.some(key=>typeof value[key]!=='string')||canonical(value,fields)!==text)fail();
 return value;
};
const importPublic=async bytes=>{
 if(bytes.length!==91||hex(bytes.subarray(0,27))!==prefix)fail();
 const key=await crypto.subtle.importKey('spki',bytes,{name:'ECDSA',namedCurve:'P-256'},true,['verify']);
 if(hex(new Uint8Array(await crypto.subtle.exportKey('spki',key)))!==hex(bytes))fail();return key;
};
const signature=value=>{
 if(!/^[a-f0-9]{128}$/.test(value))fail();
 const r=BigInt('0x'+value.slice(0,64)),s=BigInt('0x'+value.slice(64));
 if(r<=0n||r>=order||s<=0n||s>order/2n)fail();
 return Uint8Array.from(value.match(/../g),x=>parseInt(x,16));
};
const requestFields=['audience','authority_epoch','candidate_digest','minimum_revision','nonce','platform','protocol','trust_epoch'];
const envelopeFields=['expires_at','issued_at','protocol','registry_signature','request_digest','snapshot_digest','trust_signature'];
const signedFields=['expires_at','issued_at','protocol','request_digest','snapshot_digest'];
const registryDomain='I-MORTAL:AUTHENTICATION-REGISTRY:V2\n';
const trustDomain='I-MORTAL:AUTHENTICATION-REGISTRY-TRUST:V2\n';

export async function checkAuthenticationSnapshotSignatures(candidateWire,snapshotWire,envelopeWire,requestWire,registrySpki,trustSpki) {
 try {
  const started=performance.now(),before=Math.floor(Date.now()/1000);
  const candidateCopy=copy(candidateWire),snapshotCopy=copy(snapshotWire),envelopeCopy=copy(envelopeWire),requestCopy=copy(requestWire);
  const registryCopy=copy(registrySpki,91),trustCopy=copy(trustSpki,91);
  const request=parse(requestCopy,requestFields),envelope=parse(envelopeCopy,envelopeFields);
  if(request.audience!=='imortal-authentication-registry'||request.protocol!=='imortal-authentication-registry-request-v2'||
    !positive(request.authority_epoch)||!positive(request.trust_epoch)||!positive(request.minimum_revision)||
    !/^[a-f0-9]{64}$/.test(request.nonce)||request.nonce==='0'.repeat(64)||
    !/^[a-f0-9]{64}$/.test(request.candidate_digest)||request.candidate_digest!==await digest(candidateCopy)||
    envelope.protocol!=='imortal-authentication-registry-receipt-v2'||
    envelope.request_digest!==await digest(requestCopy)||envelope.snapshot_digest!==await digest(snapshotCopy))fail();
  if(!positive(envelope.issued_at)||!positive(envelope.expires_at))fail();
  const issued=Number(envelope.issued_at),expires=Number(envelope.expires_at);
  if(issued>before||before-issued>5||expires<=before||expires-issued>15)fail();
  const review=await reviewAuthenticationBinding(candidateCopy,snapshotCopy);
  if(request.authority_epoch!==review.snapshot.authority_epoch||request.platform!==review.snapshot.platform||
    Number(request.minimum_revision)>Number(review.snapshot.registry_revision)||hex(registryCopy)===hex(trustCopy))fail();
  const authorityFingerprints=[await digest(registryCopy),await digest(trustCopy)];
  if(['original_fingerprint','authentication_fingerprint','transaction_approval_fingerprint','manual_fingerprint','agent_fingerprint']
    .some(key=>authorityFingerprints.includes(review.snapshot[key])))fail();
  const registryKey=await importPublic(registryCopy),trustKey=await importPublic(trustCopy);
  const payload=canonical(envelope,signedFields);
  if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},registryKey,signature(envelope.registry_signature),encoder.encode(registryDomain+payload)))fail();
  if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},trustKey,signature(envelope.trust_signature),encoder.encode(trustDomain+payload)))fail();
  const after=Math.floor(Date.now()/1000),finished=performance.now();
  if(after<before||after-issued>5||after>=expires||!Number.isFinite(started)||!Number.isFinite(finished)||finished<started||finished-started>=5000)fail();
  // No durable nonce consumption, pin enrollment, native trust or current registry
  // commitment follows from this signature check. Result must not issue sessions.
  return Object.freeze({kind:'signature-checked-authentication-snapshot-not-enrollment-authority',review,
    request:Object.freeze(request),expiresAt:expires});
 }catch{fail();}
}
