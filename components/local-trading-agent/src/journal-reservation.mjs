// I_Mortal trusted storage input projection, not authorization or a model tool.
import {types} from 'node:util';
export function I_MortalJournalReservation(value){
 const deny=()=>{throw Error('INVALID_BUDGET');};
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const keys=['accountId','grantId','intentId','notional','maximum'],fields=Object.getOwnPropertyDescriptors(value),actual=Reflect.ownKeys(fields),result={};
 if(actual.length!==keys.length||actual.some(key=>!keys.includes(key)))deny();
 for(const key of keys){
  const field=fields[key];if(!field?.enumerable||!Object.hasOwn(field,'value')||typeof field.value!=='string')deny();
  const item=field.value;
  if(key==='notional'||key==='maximum'){if(item.length<1||item.length>101||item[0]==='0'||/[^0-9]/.test(item))deny();}
  else if(item.length<1||item.length>160||/[^A-Za-z0-9_.:-]/.test(item))deny();
  result[key]=item;
 }
 return Object.freeze(result);
}

export function I_MortalJournalOutcome(grantId,intentId,status,providerId){
 const reference=value=>typeof value==='string'&&value.length>=1&&value.length<=160&&!/[^A-Za-z0-9_.:-]/.test(value);
 if(!reference(grantId)||!reference(intentId))throw Error('INVALID_STORAGE_ID');
 if(status!=='submitted'&&status!=='uncertain')throw Error('INVALID_EXECUTION_STATE');
 if(providerId===null){if(status==='submitted')throw Error('INVALID_PROVIDER_REFERENCE');}
 else if(!reference(providerId))throw Error('INVALID_PROVIDER_REFERENCE');
 return Object.freeze({grantId,intentId,status,providerId});
}

export function I_MortalJournalReconciliation(accountId,grantId,providerId,status){
 for(const value of [accountId,grantId,providerId])if(typeof value!=='string'||value.length<1||value.length>160||/[^A-Za-z0-9_.:-]/.test(value))throw Error('INVALID_ORDER_RECONCILIATION');
 if(!['open','closed','canceled','expired','rejected'].includes(status))throw Error('INVALID_ORDER_RECONCILIATION');
 return Object.freeze({accountId,grantId,providerId,status});
}
