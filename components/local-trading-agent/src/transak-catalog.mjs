import {types} from 'node:util';
// Backend-only, read-only sandbox discovery. Catalog access is not partner/KYB approval.
import {readBoundedResponseJson} from './I_Mortal-bounded-response.mjs';
function catalogOptions(value,names,code){
 const deny=()=>{throw Error(code);};
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const d=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(d);
 if(keys.length!==names.length||keys.some(k=>typeof k!=='string'||!names.includes(k)||!d[k].enumerable||!Object.hasOwn(d[k],'value')))deny();
 return Object.freeze(Object.fromEntries(names.map(k=>[k,d[k].value])));
}
export class TransakSandboxCatalog {
 #key;#fetch;
 constructor(options={}){
  const {apiKey,fetchImpl}=catalogOptions(options,['apiKey','fetchImpl'],'TRANSAK_CONFIGURATION_REQUIRED');
  if(typeof apiKey!=='string'||!apiKey||apiKey.length>4096||/\s/.test(apiKey)||(typeof fetchImpl!=='function'||types.isProxy(fetchImpl)))throw Error('TRANSAK_CONFIGURATION_REQUIRED');
  this.#key=apiKey;this.#fetch=fetchImpl;
 }
 async inspect(){
  let response,data;
  try{response=await this.#fetch('https://api-stg.transak.com/cryptocoverage/api/v1/public/crypto-currencies',{method:'GET',redirect:'error',signal:AbortSignal.timeout(15000),headers:{'x-api-key':this.#key,Accept:'application/json'}});}catch{throw Error('TRANSAK_PROVIDER_UNAVAILABLE');}
  if(!response.ok)throw Error(response.status===401||response.status===403?'TRANSAK_CREDENTIAL_OR_ALLOWLIST_REJECTED':response.status===429?'TRANSAK_RATE_LIMITED':'TRANSAK_PROVIDER_UNAVAILABLE');
  try{data=await readBoundedResponseJson(response,{maximum:4000000,timeoutMs:15000});}catch{throw Error('TRANSAK_CATALOG_REJECTED');}
  if(!Array.isArray(data?.response)||data.response.length>10000)throw Error('TRANSAK_CATALOG_REJECTED');
  const rows=new Map();
  for(const row of data.response){
   const symbol=row?.symbol,network=row?.network?.name;
   if(row?.isAllowed!==true||typeof symbol!=='string'||! /^[A-Z0-9]{1,20}$/.test(symbol)||typeof network!=='string'||! /^[a-z0-9_-]{1,40}$/.test(network))continue;
   const id=symbol+':'+network;
   // Do not infer SELL eligibility from BUY/pay-in flags or catalog inclusion.
   // Conflicting duplicates make the asset ineligible until provider reconciliation.
   const sellFlag=row.isSellAllowed===true;
   if(rows.has(id)){const old=rows.get(id);rows.set(id,Object.freeze({...old,sellExplicitlyListed:old.sellExplicitlyListed&&sellFlag}));}
   else rows.set(id,Object.freeze({symbol,network,sellExplicitlyListed:sellFlag}));
  }
  return Object.freeze({environment:'staging',catalogRead:true,authenticationVerified:false,assets:Object.freeze([...rows.values()]),partnerApprovalVerified:false,liveWithdrawalsEnabled:false});
 }
}
