import {types} from 'node:util';
import {createHmac,timingSafeEqual} from 'node:crypto';
import {readBoundedResponseJson} from './I_Mortal-bounded-response.mjs';
import {requireAcceptedTreasuryJitSigning} from './treasury-jit-signing.mjs';
// Server/native-host only. Partner request signing must be supplied according to
// the partner's assigned authentication contract; never reuse an exchange signer blindly.
function catalogOptions(value,names,code){
 const deny=()=>{throw Error(code);};
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const d=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(d);
 if(keys.length!==names.length||keys.some(k=>typeof k!=='string'||!names.includes(k)||!d[k].enumerable||!Object.hasOwn(d[k],'value')))deny();
 return Object.freeze(Object.fromEntries(names.map(k=>[k,d[k].value])));
}
export class KrakenRampPartner {
 #key;#sign;#fetch;
 constructor(options={}){
  const {apiKey,signRequest,fetchImpl}=catalogOptions(options,['apiKey','signRequest','fetchImpl'],'KRAKEN_RAMP_PARTNER_CONFIGURATION_REQUIRED');
  if(typeof apiKey!=='string'||!apiKey||apiKey.length>4096||/[\r\n]/.test(apiKey)||(typeof signRequest!=='function'||types.isProxy(signRequest))||typeof fetchImpl!=='function'||types.isProxy(fetchImpl))throw Error('KRAKEN_RAMP_PARTNER_CONFIGURATION_REQUIRED');
  this.#key=apiKey;this.#sign=signRequest;this.#fetch=fetchImpl;
 }
 async buyAssets(){
  // Partner authentication signatures also require an accepted JIT/ZK profile.
  // Deny before invoking the signing callback or sending credential headers.
  requireAcceptedTreasuryJitSigning();
  const path='/b2b/ramp/buy/crypto',version='2025-04-15';
  const signature=await this.#sign(Object.freeze({method:'GET',path,body:'',version}));
  if(typeof signature!=='string'||!signature||signature.length>8192||/[\r\n]/.test(signature))throw Error('RAMP_REQUEST_SIGNATURE_REQUIRED');
  let response;
  try{response=await this.#fetch('https://nexus.kraken.com'+path,{method:'GET',headers:{'API-Key':this.#key,'API-Sign':signature,'Payward-Version':version,Accept:'application/json'},redirect:'error',signal:AbortSignal.timeout(15000)});}
  catch{throw Error('RAMP_PROVIDER_UNAVAILABLE');}
  if(!response.ok)throw Error(response.status===401||response.status===403?'RAMP_PARTNER_AUTHENTICATION_FAILED':'RAMP_PROVIDER_UNAVAILABLE');
  try{return await readBoundedResponseJson(response,{maximum:1000000,timeoutMs:15000});}catch{throw Error('RAMP_PROVIDER_UNAVAILABLE');}
 }
}
export function verifyKrakenRampWebhook(rawBody,signature,secret){
 if(!Buffer.isBuffer(rawBody)||rawBody.length>1024*1024||typeof signature!=='string'||! /^[\da-fA-F]{64}$/.test(signature)||typeof secret!=='string'||!secret)return false;
 const expected=createHmac('sha256',secret).update(rawBody).digest();return timingSafeEqual(expected,Buffer.from(signature,'hex'));
}
