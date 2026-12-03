import {createHash} from 'node:crypto';
import {types} from 'node:util';
export const VERSION=1;
export const PURPOSE='I-MORTAL/WALLET-PROVISIONING/V1';
export const ALGORITHMS=Object.freeze({ethereum:'secp256k1',solana:'ed25519',bitcoin:'secp256k1-p2wpkh'});
export const ID=/^[A-Za-z0-9_.:-]{1,128}$/;
export function canonical(value){
 if(value===null)return 'null';
 if(Array.isArray(value))return '['+value.map(canonical).join(',')+']';
 if(typeof value==='object'&&Object.getPrototypeOf(value)===Object.prototype)return '{'+Object.keys(value).sort().map(key=>JSON.stringify(key)+':'+canonical(value[key])).join(',')+'}';
 if(typeof value==='string'||typeof value==='boolean'||typeof value==='number'&&Number.isSafeInteger(value))return JSON.stringify(value);
 throw Error('INVALID_PROVISIONING_CONTEXT');
}
export const digest=value=>createHash('sha256').update(canonical(value)).digest('hex');
export function provisioningBinding(value){
 const keys=['version','purpose','custodyLocation','requestId','accountId','deviceId','deviceKeyFingerprint','wrappingKeyReference','networkSet','policyDigest','workloadDigest','storageSlot','issuedAt','expiresAt','nonce'];
 if(!value||typeof value!=='object'||types.isProxy(value))throw Error('INVALID_PROVISIONING_CONTEXT');
 const prototype=Object.getPrototypeOf(value);
 if(prototype!==Object.prototype&&prototype!==null)throw Error('INVALID_PROVISIONING_CONTEXT');
 const names=Reflect.ownKeys(value);
 if(names.length!==keys.length||names.some(k=>typeof k!=='string'||!keys.includes(k)))throw Error('INVALID_PROVISIONING_CONTEXT');
 const snapshot={};
 for(const key of keys){
  const descriptor=Object.getOwnPropertyDescriptor(value,key);
  if(!descriptor||!descriptor.enumerable||!Object.hasOwn(descriptor,'value'))throw Error('INVALID_PROVISIONING_CONTEXT');
  snapshot[key]=descriptor.value;
 }
 value=snapshot;
 if(value.version!==VERSION||value.purpose!==PURPOSE||value.custodyLocation!=='registered-device'||!['mainnet','testnet'].includes(value.networkSet))throw Error('INVALID_PROVISIONING_CONTEXT');
 for(const key of ['requestId','accountId','deviceId','wrappingKeyReference'])if(typeof value[key]!=='string'||!ID.test(value[key]))throw Error('INVALID_PROVISIONING_CONTEXT');
 for(const key of ['deviceKeyFingerprint','policyDigest','workloadDigest','storageSlot'])if(typeof value[key]!=='string'||!/^[a-f0-9]{64}$/.test(value[key]))throw Error('INVALID_PROVISIONING_CONTEXT');
 if(!Number.isSafeInteger(value.issuedAt)||value.issuedAt<0||!Number.isSafeInteger(value.expiresAt)||value.expiresAt<=value.issuedAt||value.expiresAt-value.issuedAt>120000||typeof value.nonce!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(value.nonce))throw Error('INVALID_PROVISIONING_CONTEXT');
 return Object.freeze(value);
}
export function requireFresh(binding,now){
 // No coercion: NaN/undefined would otherwise evade both range comparisons.
 if(!Number.isSafeInteger(now)||now<0)throw Error('PROVISIONING_AUTHORIZATION_EXPIRED');
 if(!binding||typeof binding!=='object'||types.isProxy(binding))throw Error('PROVISIONING_AUTHORIZATION_EXPIRED');
 const issued=Object.getOwnPropertyDescriptor(binding,'issuedAt');
 const expires=Object.getOwnPropertyDescriptor(binding,'expiresAt');
 if(!issued||!expires||!Object.hasOwn(issued,'value')||!Object.hasOwn(expires,'value')||
    !Number.isSafeInteger(issued.value)||issued.value<0||!Number.isSafeInteger(expires.value)||
    expires.value<=issued.value||expires.value-issued.value>120000||
    now<issued.value||now>=expires.value)throw Error('PROVISIONING_AUTHORIZATION_EXPIRED');
}
