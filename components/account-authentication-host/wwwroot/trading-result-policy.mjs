// I_Mortal scoped result schemas. Shape is never attestation or authorization.
// Browser input must be platform structured data, never an arbitrary Proxy.
import {validTradeExpiry} from './trade-expiry.mjs';
import {validAgentTradePerformance} from './agent-trade-performance.mjs';
import {exchangeProviderSelection} from './exchange-connection-routes.mjs';
const uuid=value=>typeof value==='string'&&value.length===36&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(value);
const text=(value,max)=>typeof value==='string'&&value.length>=1&&value.length<=max;
const time=value=>typeof value==='number'&&Number.isSafeInteger(value)&&value>0;
function record(value){
 if(!value||typeof value!=='object'||Array.isArray(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))return null;
 const fields=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(fields);
 if(keys.length>10||keys.some(key=>typeof key!=='string'||!fields[key].enumerable||!Object.hasOwn(fields[key],'value')))return null;
 return Object.fromEntries(keys.map(key=>[key,fields[key].value]));
}
const keys=(value,required,optional=[])=>required.every(key=>Object.hasOwn(value,key))&&Object.keys(value).every(key=>required.includes(key)||optional.includes(key));
export function tradingResultConnectionScope(method,payload){
 if(['cex-link-existing','cex-link-status'].includes(method)){
  try{
   const value=record(payload);
   return value&&keys(value,['exchangeId'])&&typeof value.exchangeId==='string'&&
    /^[a-z]+$/.exec(value.exchangeId)?.[0]===value.exchangeId&&value.exchangeId.length<=40?value.exchangeId:null;
  }catch{return null;}
 }
 if(!['agent-start','agent-stop','disconnect','revoke'].includes(method))return undefined;
 try{const value=record(payload);return value&&keys(value,['connectionId'])&&uuid(value.connectionId)?value.connectionId:null;}catch{return null;}
}
export function allowsTradingResult(method,result,expectedConnectionId){
 if(method==='cex-link-status'){
  const value=record(result);
  return !!value&&keys(value,['exchangeId','status'])&&typeof expectedConnectionId==='string'&&
   value.exchangeId===expectedConnectionId&&['pending','expired','linked'].includes(value.status);
 }
 if(method==='cex-link-existing'){
  const value=record(result);
  return !!value&&keys(value,['exchangeId','setupStarted'])&&typeof expectedConnectionId==='string'&&
   value.exchangeId===expectedConnectionId&&value.setupStarted===true;
 }
 if(method==='agent-stoppable-connections'){
  try{
   if(!Array.isArray(result)||Object.getPrototypeOf(result)!==Array.prototype)return false;
   const fields=Object.getOwnPropertyDescriptors(result),length=fields.length.value;
   if(length>100||Reflect.ownKeys(fields).length!==length+1)return false;
   const seen=new Set();
   for(let i=0;i<length;i++){
    const entry=fields[i];
    if(!entry?.enumerable||!Object.hasOwn(entry,'value'))return false;
    const value=record(entry.value);
    if(!value||!keys(value,['connectionId','exchangeId','network','mode'])
       ||!uuid(value.connectionId)||!['live','paper'].includes(value.mode))return false;
    const id=value.connectionId.toLowerCase();
    const provider=exchangeProviderSelection.find(row=>row.id===value.exchangeId);
    if(seen.has(id)||!provider?.networks.includes(value.network))return false;
    seen.add(id);
   }
   return true;
  }catch{return false;}
 }
 if(method==='agent-trade-performance')return validAgentTradePerformance(record(result));
 if(!['enroll','status','disconnect','revoke','bankr-chat-clear','agent-stop','agent-start'].includes(method))return true; // Other schemas remain unqualified.
 try{
  if(method==='agent-start'){
   const value=record(result);
   return !!value&&keys(value,['started','grantId','connectionId','mode','exchangeId','expiresAt'])&&
    value.started===true&&uuid(value.grantId)&&uuid(value.connectionId)&&
    (expectedConnectionId===undefined||value.connectionId===expectedConnectionId)&&
    ['paper','live'].includes(value.mode)&&text(value.exchangeId,40)&&/^[a-z0-9-]+$/.test(value.exchangeId)&&time(value.expiresAt);
  }
  if(method==='bankr-chat-clear'){
   const value=record(result);
   return !!value&&keys(value,['cleared'])&&value.cleared===true;
  }
  if(method==='agent-stop'){
   const value=record(result);
   return !!value&&(keys(value,['authorizationRevoked','processStopped','connectionId'])||
    keys(value,['authorizationRevoked','processStopped','connectionId','exchangeDisconnected'])&&typeof value.exchangeDisconnected==='boolean')&&
    value.authorizationRevoked===true&&typeof value.processStopped==='boolean'&&uuid(value.connectionId)&&
    (expectedConnectionId===undefined||value.connectionId===expectedConnectionId);
  }
  if(method==='disconnect'||method==='revoke'){
   const value=record(result);
   return !!value&&keys(value,['connectionId','connected'])&&value.connected===false&&
    uuid(expectedConnectionId)&&value.connectionId===expectedConnectionId;
  }
  if(method==='enroll'){
   const value=record(result);
   return !!value&&keys(value,['ownerDeviceId','deviceAuthenticated','paperReady','liveEnrollmentReady','liveAuthorized','expiresAt'])&&
    text(value.ownerDeviceId,256)&&/^[A-Za-z0-9_.:@+-]+$/.test(value.ownerDeviceId)&&
    ['deviceAuthenticated','paperReady','liveEnrollmentReady'].every(key=>typeof value[key]==='boolean')&&value.liveAuthorized===false&&time(value.expiresAt);
  }
  if(!Array.isArray(result)||Object.getPrototypeOf(result)!==Array.prototype)return false;
  const fields=Object.getOwnPropertyDescriptors(result),length=fields.length?.value;
  if(!Number.isInteger(length)||length<0||length>100||Reflect.ownKeys(fields).length!==length+1)return false;
  for(let i=0;i<length;i++){
   const entry=fields[i];if(!entry||!entry.enumerable||!Object.hasOwn(entry,'value'))return false;
   const value=record(entry.value);if(!value)return false;
   if(!uuid(value.connectionId)||!text(value.exchangeId,40)||!['paper','live'].includes(value.mode)||!time(value.expiresAt)||typeof value.connected!=='boolean'||value.mode==='paper'&&value.connected)return false;
   if(Object.hasOwn(value,'tradingAuthorized')||Object.hasOwn(value,'appLoginAllowed')){
    if(!keys(value,['connectionId','exchangeId','mode','expiresAt','connected','tradingAuthorized','appLoginAllowed'])||value.tradingAuthorized!==true||value.appLoginAllowed!==false)return false;
   }else if(!keys(value,['connectionId','exchangeId','network','tradeExpiry','mode','expiresAt','connected'],['market'])||
     !text(value.network,128)||(value.tradeExpiry!==null&&!validTradeExpiry(value.tradeExpiry))||Object.hasOwn(value,'market')&&!text(value.market,161))return false;
  }
  return true;
 }catch{return false;}
}
