// I_Mortal invocation-time wire data only; NOT trade approval or signing.
import {types} from 'node:util';
function fields(value,required,optional,error){
 const deny=()=>{throw Error(error);};
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const descriptors=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(descriptors),result={};
 if(keys.some(key=>typeof key!=='string'||![...required,...optional].includes(key))||required.some(key=>!Object.hasOwn(descriptors,key)))deny();
 for(const key of keys){
  const field=descriptors[key];if(!field.enumerable||!Object.hasOwn(field,'value'))deny();
  const item=field.value;
  if(key==='slippageBps'||key==='deadline'){
   if(key==='deadline'&&item===undefined)continue;
   if(!Number.isSafeInteger(item)||item<0||key==='slippageBps'&&item>100)deny();
  }else if(typeof item!=='string'||!item.length||item.length>2048)deny();
  result[key]=item;
 }
 return Object.freeze(result);
}
export function I_MortalLimitIntent(value){return fields(value,['id','market','side','amount','price'],[],'UNAUTHORIZED_ORDER');}
export function I_MortalSwapRequest(value){
 const result=fields(value,['id','amountIn','slippageBps'],['deadline','action'],'SWAP_LIMIT_EXCEEDED');
 if(Object.hasOwn(result,'action')&&!['sell','swap'].includes(result.action))throw Error('SWAP_LIMIT_EXCEEDED');
 return result;
}
