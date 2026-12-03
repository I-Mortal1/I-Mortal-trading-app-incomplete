import {parseAuthenticationEnrollmentCandidate} from './I_Mortal-authentication-enrollment.mjs';

// I_Mortal public registry comparison only. Both inputs remain UNVERIFIED data.
// No store, signing, session, attestation or authorization port is exposed here.
const fields=['account','agent_fingerprint','authentication_fingerprint','authority_epoch',
 'device','key_version','manual_fingerprint','original_fingerprint','platform',
 'protocol','registry_revision','scope','status','tenant','transaction_approval_fingerprint'];
const fail=()=>{throw new Error('AUTHENTICATION_BINDING_REVIEW_DENIED');};
const lengthOf=Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype),'byteLength').get;
const setBytes=Uint8Array.prototype.set;
const digest=/^[a-f0-9]{64}$/;
const positive=value=>/^[1-9][0-9]{0,15}$/.test(value)&&Number.isSafeInteger(Number(value));

export async function reviewAuthenticationBinding(candidateWire,snapshotWire) {
 try {
  // Complete both copies before the public-key parser's asynchronous work.
  const copy=value=>{
   if(!(value instanceof Uint8Array))fail();
   const size=lengthOf.call(value);if(size<1||size>4096)fail();
   const result=new Uint8Array(size);setBytes.call(result,value);return result;
  };
  const candidateCopy=copy(candidateWire),snapshotCopy=copy(snapshotWire);
  const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(snapshotCopy);
  const state=JSON.parse(text);
  if(!state||Array.isArray(state)||typeof state!=='object'||
   Object.keys(state).sort().join('|')!==fields.join('|')||fields.some(key=>typeof state[key]!=='string')||
   JSON.stringify(Object.fromEntries(fields.map(key=>[key,state[key]])))!==text)fail();
  if(state.protocol!=='imortal-authentication-binding-snapshot-v2'||state.status!=='active'||
   !['windows','linux','android','ios','macos'].includes(state.platform)||
   !positive(state.registry_revision)||!positive(state.authority_epoch))fail();
  const fingerprints=['original_fingerprint','authentication_fingerprint',
   'transaction_approval_fingerprint','manual_fingerprint','agent_fingerprint'].map(key=>state[key]);
  if(fingerprints.slice(0,2).some(value=>!digest.test(value)||value==='0'.repeat(64)))fail();
  const assigned=fingerprints.filter(value=>value!=='unassigned');
  if(assigned.some(value=>!digest.test(value)||value==='0'.repeat(64))||new Set(assigned).size!==assigned.length)fail();
  const candidate=(await parseAuthenticationEnrollmentCandidate(candidateCopy)).record;
  for(const key of ['tenant','account','device','key_version','original_fingerprint',
    'authentication_fingerprint','authority_epoch','scope'])if(candidate[key]!==state[key])fail();
  // A matching pair can be wholly forged. Caller MUST independently authenticate
  // snapshot provenance/currentness/consent and verify hardware possession/JIT.
  return Object.freeze({kind:'unverified-authentication-binding-review',
   candidate,snapshot:Object.freeze(state)});
 }catch{fail();}
}
