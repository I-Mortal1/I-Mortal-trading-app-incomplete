// I_Mortal configuration format only; never hardware or trusted-time admission.
import {types} from 'node:util';
// Fixed provider methods only; not enrolled RPC identity or response authority.
export function snapshotManualBroadcasterOptions(value){
 const deny=()=>{throw Error('NATIVE_TRANSACTION_EXECUTOR_REQUIRED');};
 if(!value||typeof value!=='object'||types.isProxy(value))deny();
 const prototype=Object.getPrototypeOf(value);
 if(prototype!==Object.prototype&&prototype!==null)deny();
 const allowed=['provider','journal','manifest','nativeHost','nativeWallet'];
 const keys=Reflect.ownKeys(value),result=Object.create(null);
 if(keys.length<allowed.length||keys.length>allowed.length+2)deny();
 for(const key of keys){
  if(typeof key!=='string'||!allowed.includes(key)&&!['signedHistoryAdmission','reconciliationAuthority'].includes(key))deny();
  const descriptor=Object.getOwnPropertyDescriptor(value,key);
  if(!descriptor.enumerable||!Object.hasOwn(descriptor,'value'))deny();
  result[key]=descriptor.value;
 }
 if(allowed.some(name=>!Object.hasOwn(result,name)))deny();
 return Object.freeze(result);
}
export function captureManualExecutionProvider(value){
 const deny=()=>{throw Error('NATIVE_TRANSACTION_EXECUTOR_REQUIRED');};
 if(!value||typeof value!=='object'||types.isProxy(value))deny();
 const result=Object.create(null);
 for(const name of ['broadcastTransaction','getNetwork','getCode','getTransactionReceipt','getBlockNumber','getBlock']){
  let owner=value,method;
  for(let depth=0;owner&&depth<16;depth++){
   if(types.isProxy(owner))deny();
   const descriptor=Object.getOwnPropertyDescriptor(owner,name);
   if(descriptor){
    if(!Object.hasOwn(descriptor,'value'))deny();
    method=descriptor.value;break;
   }
   owner=Object.getPrototypeOf(owner);
  }
  if(typeof method!=='function'||types.isProxy(method)||types.isGeneratorFunction(method))deny();
  result[name]=Function.prototype.bind.call(method,value);
 }
 return Object.freeze(result);
}
// Format-only validation. Runtime currentness and native identity are separate.
export function validateManualWalletPort(value){
 const deny=()=>{throw Error('NATIVE_TRANSACTION_EXECUTOR_REQUIRED');};
 if(!value||typeof value!=='object'||types.isProxy(value))deny();
 for(const name of ['prepareExecution','verifyPreparedExecution','verifyExecutionPolicy','verifyDeploymentPolicy','verifyManualSignerBinding','signManualTransaction']){
  let owner=value,method;
  for(let depth=0;owner&&depth<16;depth++){
   if(types.isProxy(owner))deny();
   const descriptor=Object.getOwnPropertyDescriptor(owner,name);
   if(descriptor){
    if(!Object.hasOwn(descriptor,'value'))deny();
    method=descriptor.value;break;
   }
   owner=Object.getPrototypeOf(owner);
  }
  if(typeof method!=='function'||types.isProxy(method)||types.isGeneratorFunction(method))deny();
 }
 return value;
}
// Capture a fixed local interface, not independent storage authority.
export function captureManualExecutionJournal(value){
 const deny=()=>{throw Error('NATIVE_TRANSACTION_EXECUTOR_REQUIRED');};
 if(!value||typeof value!=='object'||types.isProxy(value))deny();
 const result=Object.create(null);
 let retired=false,busy=false;
 const uncertain=()=>{retired=true;throw Error('EXECUTION_JOURNAL_UNCERTAIN');};
 for(const name of ['reserve','read','transition']){
  let owner=value,method;
  for(let depth=0;owner&&depth<16;depth++){
   if(types.isProxy(owner))deny();
   const descriptor=Object.getOwnPropertyDescriptor(owner,name);
   if(descriptor){
    if(!Object.hasOwn(descriptor,'value'))deny();
    method=descriptor.value;break;
   }
   owner=Object.getPrototypeOf(owner);
  }
  if(typeof method!=='function'||types.isProxy(method)||types.isAsyncFunction(method)||types.isGeneratorFunction(method))deny();
  const bound=Function.prototype.bind.call(method,value);
  result[name]=(...args)=>{
   if(retired||busy)uncertain();
   busy=true;
   try{
   const output=bound(...args);
   if(retired)uncertain();
   // Never assimilate thenables or inspect Promise properties. A producer's
   // asynchronous effect cannot be cancelled by this synchronous consumer.
   if(types.isProxy(output)||types.isPromise(output))uncertain();
   if(name!=='read'){
    if(output!==undefined)uncertain();
   }else if(output!==null){
    if(!output||typeof output!=='object')uncertain();
    const prototype=Object.getPrototypeOf(output);
    if(prototype!==Object.prototype&&prototype!==null)uncertain();
    if(Object.getOwnPropertyDescriptor(output,'then')||prototype===Object.prototype&&Object.getOwnPropertyDescriptor(prototype,'then'))uncertain();
   }
   return output;
   }catch{uncertain();}
   finally{busy=false;}
  };
 }
 return Object.freeze(result);
}
export function requireManualReservationReadback(value,expected){
 const deny=()=>{throw Error('EXECUTION_RESERVATION_REQUIRED');};
 const fields=['request_id','account','device','session','plan_digest','state','chain','signer','nonce','tx_hash'];
 function snapshot(record){
  if(!record||typeof record!=='object'||types.isProxy(record))deny();
  const prototype=Object.getPrototypeOf(record);
  if(prototype!==Object.prototype&&prototype!==null)deny();
  const keys=Reflect.ownKeys(record),result=Object.create(null);
  if(keys.length!==fields.length)deny();
  for(const key of keys){
   if(typeof key!=='string'||!fields.includes(key))deny();
   const descriptor=Object.getOwnPropertyDescriptor(record,key);
   if(!descriptor.enumerable||!Object.hasOwn(descriptor,'value'))deny();
   result[key]=descriptor.value;
  }
  return result;
 }
 const actual=snapshot(value),wanted=snapshot(expected);
 for(const key of fields){
  if(key==='tx_hash'){if(actual[key]!==null||wanted[key]!==null)deny();}
  else if(key==='nonce'){if(!Number.isSafeInteger(actual[key])||actual[key]<0||actual[key]!==wanted[key])deny();}
  else if(typeof actual[key]!=='string'||actual[key]!==wanted[key])deny();
 }
 if(actual.state!=='reserved')deny();
 return true;
}
export function snapshotManualReservation(value){
 const deny=()=>{throw Error('CHAT_APPROVAL_EXPIRED');};
 if(!value||typeof value!=='object'||types.isProxy(value))deny();
 const prototype=Object.getPrototypeOf(value);
 if(prototype!==Object.prototype&&prototype!==null)deny();
 const required=['accountId','requestId','planDigest','expiresAt'],keys=Reflect.ownKeys(value),result=Object.create(null);
 if(keys.length!==required.length)deny();
 for(const key of keys){
  if(typeof key!=='string'||!required.includes(key))deny();
  const descriptor=Object.getOwnPropertyDescriptor(value,key);
  if(!descriptor.enumerable||!Object.hasOwn(descriptor,'value'))deny();
  result[key]=descriptor.value;
 }
 if(typeof result.accountId!=='string'||!result.accountId||result.accountId.length>256||/[\x00-\x20\x7f]/.test(result.accountId)||
    typeof result.requestId!=='string'||/^[A-Za-z0-9_.:-]{1,160}$/.exec(result.requestId)?.[0]!==result.requestId||
    typeof result.planDigest!=='string'||/^[a-f0-9]{64}$/.exec(result.planDigest)?.[0]!==result.planDigest||
    typeof result.expiresAt!=='number'||!Number.isSafeInteger(result.expiresAt)||result.expiresAt<0)deny();
 return Object.freeze(result);
}
// Value validation only. A nondecreasing callback is not trusted-time evidence.
export function createManualExecutorClock(clock){
 const deny=()=>{throw Error('MANUAL_EXECUTION_TIME_REQUIRED');};
 if(typeof clock!=='function'||types.isProxy(clock))deny();
 let last=-1,busy=false,retired=false;
 return ()=>{
  if(retired||busy){retired=true;deny();}
  busy=true;
  try{
   const now=clock();
   if(retired||typeof now!=='number'||!Number.isSafeInteger(now)||now<0||now>Number.MAX_SAFE_INTEGER-120000||now<last)deny();
   last=now;return now;
  }catch{retired=true;deny();}
  finally{busy=false;}
 };
}
export function snapshotManualExecutorOptions(value){
 const deny=()=>{throw Error('NATIVE_TRANSACTION_EXECUTOR_REQUIRED');};
 if(!value||typeof value!=='object'||types.isProxy(value))deny();
 const prototype=Object.getPrototypeOf(value);
 if(prototype!==Object.prototype&&prototype!==null)deny();
 const allowed=['nativeHost','nativeWallet','manifest','provider','journal','signerConfiguration','recordVerifiedTransaction','settlementHistory','signedHistoryAdmission','signedHistoryPublication','reconciliationAuthority','clock'];
 const keys=Reflect.ownKeys(value),result=Object.create(null);
 if(keys.length>allowed.length)deny();
 for(const key of keys){
  if(typeof key!=='string'||!allowed.includes(key))deny();
  const descriptor=Object.getOwnPropertyDescriptor(value,key);
  if(!descriptor.enumerable||!Object.hasOwn(descriptor,'value'))deny();
  result[key]=descriptor.value;
 }
 for(const name of ['clock','recordVerifiedTransaction'])
  if(typeof result[name]!=='function'||types.isProxy(result[name]))deny();
 return Object.freeze(result);
}
