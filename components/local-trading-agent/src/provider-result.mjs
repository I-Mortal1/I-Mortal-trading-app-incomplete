// I_Mortal public result projection only; identity syntax is NOT chain proof.
import {types} from 'node:util';
function reader(value,error){
 const deny=()=>{throw Error(error);};
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 return {deny,read:key=>{
  const field=Object.getOwnPropertyDescriptor(value,key);if(!field)return undefined;
  if(!field.enumerable||!Object.hasOwn(field,'value'))deny();return field.value;
 }};
}
const reference=value=>typeof value==='string'&&value.length>=1&&value.length<=160&&!/[^A-Za-z0-9_.:-]/.test(value);
export function I_MortalOrderResult(value){
 const {read,deny}=reader(value,'ORDER_RECONCILIATION_MISMATCH'),id=read('id');if(!reference(id))deny();return Object.freeze({id});
}
export function I_MortalCancelResult(value,expectedOrderId){
 const {read,deny}=reader(value,'CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED'),id=read('id');
 if(!reference(expectedOrderId)||!reference(id)||id!==expectedOrderId)deny();return Object.freeze({id});
}
export function I_MortalGasSubmission(value){
 const error='WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN';
 if(typeof value==='string'){if(!reference(value))throw Error(error);return Object.freeze({reference:value,result:value});}
 const {read,deny}=reader(value,error),found=[];
 for(const key of ['hash','reference','signature']){const item=read(key);if(item===undefined||item===null)continue;if(!reference(item))deny();found.push([key,item]);}
 if(found.length!==1)deny();const [key,item]=found[0];return Object.freeze({reference:item,result:Object.freeze({[key]:item})});
}
export function I_MortalSwapResult(value){
 const {read,deny}=reader(value,'INVALID_SWAP_TRANSACTION'),hash=read('hash'),signature=read('signature');
 const hasHash=hash!==null&&hash!==undefined,hasSignature=signature!==null&&signature!==undefined;
 if(hasHash===hasSignature||hasHash&&!reference(hash)||hasSignature&&!reference(signature))deny();
 return Object.freeze(hasHash?{hash}:{signature});
}
export function I_MortalOrderObservation(value){
 const {read,deny}=reader(value,'ORDER_RECONCILIATION_MISMATCH'),id=read('id'),symbol=read('symbol'),status=read('status');
 if(!reference(id)||typeof symbol!=='string'||!symbol.length||symbol.length>161||!['open','closed','canceled','expired','rejected'].includes(status))deny();
 const result={id,symbol,status};
 for(const key of ['filled','remaining']){
  const item=read(key);if(item===undefined)continue;
  if(item!==null&&(typeof item!=='number'||!Number.isFinite(item)||item<0))deny();result[key]=item;
 }
 return Object.freeze(result);
}

// Project scoped journal metadata, not proof of provider identity or ownership.
export function I_MortalJournalRows(value){
 const error='ORDER_RECONCILIATION_MISMATCH',deny=()=>{throw Error(error);};
 if(types.isProxy(value)||!Array.isArray(value)||Object.getPrototypeOf(value)!==Array.prototype)deny();
 const length=Object.getOwnPropertyDescriptor(value,'length')?.value;
 if(!Number.isSafeInteger(length)||length<0||length>100000)deny();
 const result=[];
 for(let i=0;i<length;i++){
  const field=Object.getOwnPropertyDescriptor(value,String(i));
  if(!field?.enumerable||!Object.hasOwn(field,'value'))deny();
  const {read}=reader(field.value,error),providerId=read('providerId'),status=read('status');
  if(!['reserved','submitted','uncertain'].includes(status)||providerId!==null&&!reference(providerId))deny();
  result.push(Object.freeze({providerId,status}));
 }
 return Object.freeze(result);
}

export function I_MortalOrderIdentity(value){
 if(!reference(value))throw Error('UNKNOWN_ORDER');
 return value;
}

export function I_MortalJournalPage(value,after){
 const {read,deny}=reader(value,'ORDER_RECONCILIATION_MISMATCH'),rows=read('rows'),nextCursor=read('nextCursor');
 if(typeof after!=='string'||after!==''&&!reference(after)||types.isProxy(rows)||!Array.isArray(rows)||Object.getPrototypeOf(rows)!==Array.prototype)deny();
 const length=Object.getOwnPropertyDescriptor(rows,'length')?.value;
 if(!Number.isSafeInteger(length)||length>5)deny();
 let previous=after;const projected=[];
 for(let i=0;i<length;i++){
  const field=Object.getOwnPropertyDescriptor(rows,String(i));if(!field?.enumerable||!Object.hasOwn(field,'value'))deny();
  const row=reader(field.value,'ORDER_RECONCILIATION_MISMATCH'),intentId=row.read('intentId'),providerId=row.read('providerId'),status=row.read('status');
  if(!reference(intentId)||intentId<=previous||!reference(providerId)||!['submitted','uncertain'].includes(status))deny();
  previous=intentId;projected.push(Object.freeze({providerId,status}));
 }
 if(nextCursor!==''&&(length!==5||nextCursor!==previous))deny();
 return Object.freeze({rows:Object.freeze(projected),nextCursor});
}
