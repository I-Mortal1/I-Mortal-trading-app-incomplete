// Public binding metadata only. Syntax/equality do not establish native authority.
import {types} from 'node:util';
const fields=Object.freeze(['accountId','credentialRef','exchangeId','network','ownerDeviceId','bindingHash']);
const deny=()=>{throw Error('PROTECTED_CREDENTIAL_METADATA_REQUIRED');};
function record(value){
 if(!value||typeof value!=='object'||types.isProxy(value))deny();
 const prototype=Object.getPrototypeOf(value);if(prototype!==Object.prototype&&prototype!==null)deny();
 const keys=Reflect.ownKeys(value);if(keys.length!==fields.length)deny();
 const out=Object.create(null);
 for(const key of keys){
  if(typeof key!=='string'||!fields.includes(key))deny();
  const descriptor=Object.getOwnPropertyDescriptor(value,key);
  if(!descriptor.enumerable||!Object.hasOwn(descriptor,'value'))deny();
  const item=descriptor.value;
  if(typeof item!=='string'||!item.length||item.length>160||/[\x00-\x1f\x7f]/.test(item))deny();
  if(key==='bindingHash'&&(!/^[a-f0-9]{64}$/.test(item)||/^0+$/.test(item)))deny();
  out[key]=item;
 }
 return out;
}
export function I_MortalCredentialMetadata(value,expected){
 const scope=record(expected),result=record(value);
 for(const key of fields)if(result[key]!==scope[key])deny();
 return Object.freeze(result);
}
