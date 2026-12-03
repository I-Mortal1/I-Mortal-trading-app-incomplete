// I_Mortal public trading identity projection, NOT authentication or delegation.
import {types} from 'node:util';
export function I_MortalTradingCaller(value){
 const deny=()=>{throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');};
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const result={};
 for(const key of ['accountId','agentId','ownerDeviceId','sessionId','authentication','grantId','signerAddress']){
  const field=Object.getOwnPropertyDescriptor(value,key);
  if(!field){if(['accountId','agentId','ownerDeviceId','sessionId'].includes(key))deny();continue;}
  if(!Object.hasOwn(field,'value')||typeof field.value!=='string'||!field.value.length||field.value.length>256||/[\x00-\x20\x7f]/.test(field.value))deny();
  result[key]=field.value;
 }
 if(result.authentication==='trading-delegation'&&(!result.grantId||!result.signerAddress))deny();
 return Object.freeze(result);
}
