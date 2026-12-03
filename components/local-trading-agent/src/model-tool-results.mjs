import {types} from 'node:util';
import {publicToolData} from './llm-auth-boundary.mjs';
// Select fields before traversing values. Unknown fields are not model data,
// regardless of their names. This is not proof that permitted text is secret-free.
const text='text',number='number',quantity='quantity',bool='bool';
const common={available:bool,message:text,source:text,observedAt:text};
const connection={connectionId:text,exchangeId:text,network:text,market:text,tradeExpiry:text,mode:text,expiresAt:quantity,connected:bool};
const asset={network:text,asset:text,symbol:text,balance:quantity,value:quantity};
const transaction={reference:text,type:text,status:text,asset:text,amount:quantity,network:text,createdAt:text};
const point={at:number,price:number};
const listing={name:text,symbol:text,network:text,address:text,contractStatus:text,priceUsd:quantity,change24h:quantity,detailKey:text};
const source={source:text,status:text,count:number,hasMore:bool,coverage:text,nextPage:number};
const array=(item,max)=>({item,max});
function project(value,schema){
 if(value===null)return null;
 if(typeof schema==='string'){
  if(schema===bool&&typeof value==='boolean')return value;
  if((schema===number||schema===quantity)&&typeof value==='number'&&Number.isFinite(value))return value;
  if((schema===text||schema===quantity)&&typeof value==='string'&&value.length<=512)return value;
  throw Error('CHAT_DATA_UNAVAILABLE');
 }
 if(!value||typeof value!=='object'||types.isProxy(value))throw Error('CHAT_DATA_UNAVAILABLE');
 if(schema.item){
  if(!Array.isArray(value))throw Error('CHAT_DATA_UNAVAILABLE');
  const length=Object.getOwnPropertyDescriptor(value,'length')?.value;
  if(!Number.isSafeInteger(length)||length>schema.max)throw Error('CHAT_DATA_UNAVAILABLE');
  return Array.from({length},(_,i)=>{
   const entry=Object.getOwnPropertyDescriptor(value,String(i));
   if(!entry||!entry.enumerable||!Object.hasOwn(entry,'value'))throw Error('CHAT_DATA_UNAVAILABLE');
   return project(entry.value,schema.item);
  });
 }
 if(![Object.prototype,null].includes(Object.getPrototypeOf(value)))throw Error('CHAT_DATA_UNAVAILABLE');
 const output=Object.create(null);
 for(const [key,shape] of Object.entries(schema)){
  const entry=Object.getOwnPropertyDescriptor(value,key);
  if(!entry)continue;
  if(!entry.enumerable||!Object.hasOwn(entry,'value'))throw Error('CHAT_DATA_UNAVAILABLE');
  if(entry.value!==undefined)output[key]=project(entry.value,shape);
 }
 return output;
}
export function projectModelToolResult(name,args,value){
 let schema;
 switch(name){
  case 'agent_status':schema={...common,liveExecutionEnabled:bool,ownerKeyUseAllowed:bool,interpreterConfigured:bool,agentRuntimeConfigured:bool,oneclawConnected:bool,transactionConfigured:bool,connections:array(connection,100)};break;
  case 'trade_status':schema={...common,id:text,symbol:text,status:text,filled:quantity,remaining:quantity,feeReconciliation:text};break;
  case 'account_data':
   if(!args||typeof args!=='object'||types.isProxy(args)||![Object.prototype,null].includes(Object.getPrototypeOf(args)))throw Error('CHAT_DATA_UNAVAILABLE');
   const entry=Object.getOwnPropertyDescriptor(args,'section');
   if(!entry||!entry.enumerable||!Object.hasOwn(entry,'value')||typeof entry.value!=='string')throw Error('CHAT_DATA_UNAVAILABLE');
   const section=entry.value;
   schema={...common,section:text,currency:text};
   if(section==='balances')Object.assign(schema,{totalValue:quantity,assets:array(asset,30)});
   else if(section==='transactions')schema.transactions=array(transaction,30);
   else if(section==='pnl')Object.assign(schema,{realized:quantity,unrealized:quantity,total:quantity,percentage:quantity,period:text,averageCost:quantity});
   else throw Error('CHAT_DATA_UNAVAILABLE');
   break;
  case 'market_search':schema={...common,sources:array(source,30),listings:array(listing,12),coverage:text};break;
  case 'market_history':schema={...common,priceUsd:quantity,marketCapUsd:quantity,volume24hUsd:quantity,range:text,observations:number,sampleReturnVolatilityPct:number,volatilityDefinition:text,first:point,last:point,notes:array(text,12)};break;
  default:throw Error('CHAT_DATA_UNAVAILABLE');
 }
 const result=project(value,schema);
 if(result===null)throw Error('CHAT_DATA_UNAVAILABLE');
 return publicToolData(result);
}
