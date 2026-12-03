// I_Mortal public identity snapshot. Projection is not authentication.
import {types} from 'node:util';
export function I_MortalCallerIdentity(value){
 const deny=()=>{throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');};
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const result={};
 for(const key of ['accountId','agentId','ownerDeviceId','sessionId']){
  const field=Object.getOwnPropertyDescriptor(value,key);
  if(!field||!Object.hasOwn(field,'value')||typeof field.value!=='string'||!field.value.length||field.value.length>256||/[\x00-\x20\x7f]/.test(field.value))deny();
  result[key]=field.value;
 }
 return Object.freeze(result);
}
