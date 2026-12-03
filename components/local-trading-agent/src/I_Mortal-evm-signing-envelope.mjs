// I_Mortal provider-neutral public EVM envelope normalization/verification only.
// No signing, credential, provider transport, vault or original-device-key operations.
import {Transaction,getAddress} from 'ethers';
import {types} from 'node:util';
const fields=Object.freeze(['type','chainId','to','value','data','nonce','gasLimit','maxFeePerGas','maxPriorityFeePerGas']);
const maximumUint256=(1n<<256n)-1n;
const exact=(pattern,value)=>typeof value==='string'&&pattern.exec(value)?.[0]===value;
// Bounded primitive ASCII wire bytes; no repeated regex groups or coercion.
const hex=(value,maximum,allowEmpty)=>{
 if(typeof value!=='string'||value.length>(maximum*2+2)||value.length<(allowEmpty?2:4)||value.length%2!==0||value[0]!=='0'||value[1]!=='x')return false;
 for(let i=2;i<value.length;i++){const c=value.charCodeAt(i);if(!((c>=48&&c<=57)||(c>=65&&c<=70)||(c>=97&&c<=102)))return false;}
 return true;
};
const uint=value=>{if(typeof value!=='string'||value.length>78||!exact(/^(?:0|[1-9]\d{0,77})$/,value))throw Error();const n=BigInt(value);if(n>maximumUint256)throw Error();return n;};
export function normalizeEvmEnvelope(value){
 try{
  // Reject observable hooks before any property read; copy descriptors once.
  if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))throw Error();
  const keys=Reflect.ownKeys(value);
  if(keys.length!==fields.length||keys.some(key=>typeof key!=='string'||!fields.includes(key)))throw Error();
  const descriptors=Object.getOwnPropertyDescriptors(value),copy=Object.create(null);
  for(const key of fields){const d=descriptors[key];if(!d||!d.enumerable||!Object.hasOwn(d,'value'))throw Error();copy[key]=d.value;}
  if(copy.type!==2||!Number.isSafeInteger(copy.nonce)||copy.nonce<0||Object.is(copy.nonce,-0)||
     !hex(copy.data,65536,true)||typeof copy.to!=='string'||copy.to.length!==42||!exact(/^0x[\da-f]{40}$/i,copy.to))throw Error();
  const chain=uint(copy.chainId),gas=uint(copy.gasLimit),fee=uint(copy.maxFeePerGas),priority=uint(copy.maxPriorityFeePerGas);uint(copy.value);
  if(chain<=0n||chain>BigInt(Number.MAX_SAFE_INTEGER)||gas<=0n||gas>BigInt(Number.MAX_SAFE_INTEGER)||fee<=0n||priority>fee||/^0x0{40}$/i.test(copy.to))throw Error();
  return Object.freeze({...copy,to:getAddress(copy.to),data:copy.data.toLowerCase()});
 }catch{throw Error('INVALID_SIGNING_ENVELOPE');}
}
export function verifyEvmSignedEnvelope(expected,raw,signerAddress){
 try{
  // Serialized public wire bytes only. Never let a provider object invoke
  // ethers object/field hooks; bound input before regex or RLP parsing.
  if(!hex(raw,131072,false)||typeof signerAddress!=='string'||signerAddress.length!==42||!exact(/^0x[\da-f]{40}$/i,signerAddress))return false;
  const plan=normalizeEvmEnvelope(expected),tx=Transaction.from(raw);
  return tx.isSigned()&&tx.type===2&&tx.from===getAddress(signerAddress)&&tx.chainId===BigInt(plan.chainId)&&tx.to===plan.to&&tx.value===BigInt(plan.value)&&tx.data.toLowerCase()===plan.data&&tx.nonce===plan.nonce&&tx.gasLimit===BigInt(plan.gasLimit)&&tx.maxFeePerGas===BigInt(plan.maxFeePerGas)&&tx.maxPriorityFeePerGas===BigInt(plan.maxPriorityFeePerGas)&&tx.accessList?.length===0;
 }catch{return false;}
}

// Public reply data only, never proof of authorization, attestation or custody.
// Independent policy/currentness and exact signed-envelope checks remain required.
export function snapshotEvmSignOnlyReply(value){
 try{
  if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))throw Error();
  const required=['status','keyRef','keyFingerprint','signed_tx','tx_hash'],keys=Reflect.ownKeys(value);
  if(keys.length!==required.length||keys.some(key=>typeof key!=='string'||!required.includes(key)))throw Error();
  const descriptors=Object.getOwnPropertyDescriptors(value),copy=Object.create(null);
  for(const key of required){const d=descriptors[key];if(!d||!d.enumerable||!Object.hasOwn(d,'value')||typeof d.value!=='string')throw Error();copy[key]=d.value;}
  if(copy.status!=='sign_only'||copy.keyRef.length<1||copy.keyRef.length>1024||/[\x00-\x20\x7f]/.test(copy.keyRef)||copy.keyFingerprint.length!==64||!exact(/^[a-f0-9]{64}$/,copy.keyFingerprint)||/^0+$/.test(copy.keyFingerprint)||!hex(copy.signed_tx,131072,false)||copy.tx_hash.length!==66||!exact(/^0x[\da-f]{64}$/i,copy.tx_hash))throw Error();
  return Object.freeze(copy);
 }catch{throw Error('INVALID_SIGNING_REPLY');}
}
