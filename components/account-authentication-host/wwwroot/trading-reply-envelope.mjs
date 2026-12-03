// I_Mortal wire shape only; not trusted provenance or transaction confirmation.
// Browser callers must supply native structured/decoded data, never a Proxy.
import {isTradingPublicError} from './trading-public-errors.mjs';
export function tradingReplyEnvelope(value,channel='imortal.trading.v1',expectedId){
 try{
  if(!value||typeof value!=='object'||Array.isArray(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))return null;
  const fields=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(fields);
  if(keys.some(key=>typeof key!=='string'||!fields[key].enumerable||!Object.hasOwn(fields[key],'value')))return null;
  const read=key=>fields[key]?.value;
  const id=read('id'),ok=read('ok');
  if(read('channel')!==channel||typeof id!=='string'||expectedId!==undefined&&id!==expectedId||typeof ok!=='boolean')return null;
  const allowed=ok?['channel','id','ok','result']:['channel','id','ok','error'];
  if(keys.some(key=>!allowed.includes(key))||!['channel','id','ok'].every(key=>Object.hasOwn(fields,key)))return null;
  if(!ok&&(keys.length!==4||typeof read('error')!=='string'||read('error').length<1||read('error').length>128||!/^[A-Z][A-Z0-9_]*$/.test(read('error'))))return null;
  if(!ok&&!isTradingPublicError(read('error')))return null;
  return Object.freeze({channel,id,ok,...(ok?(Object.hasOwn(fields,'result')?{result:read('result')}:{ }):{error:read('error')})});
 }catch{return null;}
}
