import {createHash,createPublicKey} from 'node:crypto';
import {types} from 'node:util';
import {pinGateway} from './pinned-gateway.mjs';
const required=()=>{throw Error('INDEPENDENT_APPROVAL_KEY_REQUIRED');};
function record(value,fields){
 if(!value||typeof value!=='object'||types.isProxy(value))required();
 const prototype=Object.getPrototypeOf(value);
 if(prototype!==Object.prototype&&prototype!==null)required();
 const keys=Reflect.ownKeys(value),result=Object.create(null);
 if(keys.length!==fields.length)required();
 for(const key of keys){
  if(typeof key!=='string'||!fields.includes(key))required();
  const descriptor=Object.getOwnPropertyDescriptor(value,key);
  if(!descriptor.enumerable||!Object.hasOwn(descriptor,'value'))required();
  result[key]=descriptor.value;
 }
 return result;
}
function port(host,name){
 if(!host||typeof host!=='object'||types.isProxy(host))required();
 return pinGateway(host,[name],'INDEPENDENT_APPROVAL_KEY_REQUIRED');
}
async function reply(operation,fields){
 if(types.isProxy(operation))required();
 if(types.isPromise(operation)){
  if(Object.getPrototypeOf(operation)!==Promise.prototype||Reflect.ownKeys(operation).some(key=>typeof key==='string'))required();
  operation=await operation;
 }
 return record(operation,fields);
}
function publicP256(encoded){
 if(typeof encoded!=='string'||encoded.length<80||encoded.length>256||/^[A-Za-z0-9_-]+$/.exec(encoded)?.[0]!==encoded)required();
 try{
  const der=Buffer.from(encoded,'base64url');
  if(der.toString('base64url')!==encoded)required();
  const key=createPublicKey({key:der,format:'der',type:'spki'});
  if(key.type!=='public'||key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails.namedCurve!=='prime256v1')required();
  const canonical=key.export({format:'der',type:'spki'});
  if(!canonical.equals(der))required();
  return {key,fingerprint:createHash('sha256').update(canonical).digest('hex')};
 }catch{required();}
}
// Public decoded registry metadata only; a callback or hardwareVerified flag is
// not independent enrollment evidence. The native registry remains unaccepted.
// Original device root is only compared as a public key, never used to sign.
function callerRecord(caller){
 if(!caller||typeof caller!=='object'||types.isProxy(caller))required();
 const allowed=['accountId','ownerDeviceId','sessionId','agentId','authentication','grantId','signerAddress'],fields=Reflect.ownKeys(caller);
 if(fields.some(key=>typeof key!=='string'||!allowed.includes(key)))required();
 const who=record(caller,fields);
 for(const name of ['accountId','ownerDeviceId','sessionId'])if(!Object.hasOwn(who,name))required();
 for(const name of fields)if(typeof who[name]!=='string'||/^[A-Za-z0-9_.:-]{1,160}$/.exec(who[name])?.[0]!==who[name])required();
 if(who.authentication!==undefined&&(who.authentication!=='trading-delegation'||!who.agentId||!who.grantId||!/^0x[\da-fA-F]{40}$/.test(who.signerAddress??'')))required();
 if(who.authentication===undefined&&(who.grantId!==undefined||who.signerAddress!==undefined))required();
 return Object.freeze(who);
}
async function ownerRecord(ownerRead,who){
 try{
 const owner=await reply(ownerRead.invoke('verifiedOwner',who.accountId,who.ownerDeviceId,who),['accountId','ownerDeviceId','revoked','hardwareVerified','walletOwner','publicKeySpkiDer']);
 ownerRead.current();
 if(owner.accountId!==who.accountId||owner.ownerDeviceId!==who.ownerDeviceId||owner.revoked!==false||owner.hardwareVerified!==true||owner.walletOwner!==true)throw Error('VERIFIED_REGISTERED_DEVICE_REQUIRED');
 const parsed=publicP256(owner.publicKeySpkiDer);
 ownerRead.current();
 return Object.freeze({...owner,keyFingerprint:parsed.fingerprint});
 }finally{ownerRead.current();}
}
export function requireTradingOwnerRegistry(host){port(host,'verifiedOwner');return host;}
export async function verifiedTradingOwner(host,caller){
 const who=callerRecord(caller),ownerRead=port(host,'verifiedOwner');
 return ownerRecord(ownerRead,who);
}
export async function verifiedTradingApprovalKey(host,caller){
 const who=callerRecord(caller),ownerRead=port(host,'verifiedOwner'),approvalRead=port(host,'verifiedTradingApprovalKey');
 try{
 ownerRead.current();approvalRead.current();
 const owner=await ownerRecord(ownerRead,who);
 ownerRead.current();approvalRead.current();
 const approval=await reply(approvalRead.invoke('verifiedTradingApprovalKey',who.accountId,who.ownerDeviceId,who),['accountId','ownerDeviceId','revoked','hardwareVerified','purpose','biometricPerUse','biometricModality','publicKeySpkiDer']);
 ownerRead.current();approvalRead.current();
 if(approval.accountId!==who.accountId||approval.ownerDeviceId!==who.ownerDeviceId||approval.revoked!==false||approval.hardwareVerified!==true||approval.purpose!=='trading-approval'||approval.biometricPerUse!==true||!['face-id','strong-biometric'].includes(approval.biometricModality))required();
 const approvalKey=publicP256(approval.publicKeySpkiDer);
 if(approvalKey.fingerprint===owner.keyFingerprint)throw Error('OWNER_KEY_USE_FORBIDDEN');
 return Object.freeze({...approval,publicKey:approvalKey.key,keyFingerprint:approvalKey.fingerprint});
 }finally{ownerRead.current();approvalRead.current();}
}
