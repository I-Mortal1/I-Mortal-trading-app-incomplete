// Trusted composition preflight only; not device, TEE or service admission.
import {types} from 'node:util';
import {isAbsolute} from 'node:path';
import {pinGateway} from './pinned-gateway.mjs';
import exchangeCatalog from '../../account-authentication-host/wwwroot/exchange-catalog.json' with {type:'json'};
const deny=()=>{throw Error('NATIVE_HOST_INTEGRATION_REQUIRED');};
const callable=value=>typeof value==='function'&&!types.isProxy(value);
function data(value,allowed){
 if(!value||typeof value!=='object'||types.isProxy(value))deny();
 const prototype=Object.getPrototypeOf(value);
 if(prototype!==Object.prototype&&prototype!==null)deny();
 const keys=Reflect.ownKeys(value),out=Object.create(null);
 if(keys.length>allowed.length)deny();
 for(const key of keys){
  if(typeof key!=='string'||!allowed.includes(key))deny();
  const descriptor=Object.getOwnPropertyDescriptor(value,key);
  if(!descriptor.enumerable||!Object.hasOwn(descriptor,'value'))deny();
  out[key]=descriptor.value;
 }
 return out;
}
const bindingNetworks = new Map(exchangeCatalog.providers.map(({id,networks}) => [id,new Set(networks)]));

export function snapshotProtectedBindingInput(value){
 try{
  const {exchangeId,network,configuration:input}=data(value,['exchangeId','network','configuration']);
  const {executionRef}=data(input,['executionRef']);
  if(typeof exchangeId!=='string'||typeof network!=='string'||typeof executionRef!=='string'
     ||/^[a-f0-9]{64}$/.exec(executionRef)?.[0]!==executionRef||executionRef==='0'.repeat(64)
     ||bindingNetworks.get(exchangeId)?.has(network)!==true)deny();
  return Object.freeze({exchangeId,network,configuration:Object.freeze({executionRef})});
 }catch{throw Error('TEE_PROTECTED_EXECUTION_REQUIRED');}
}

function property(value,name){
 if(!value||typeof value!=='object'||types.isProxy(value))deny();
 let owner=value;
 for(let depth=0;owner&&depth<16;depth++){
  if(types.isProxy(owner))deny();
  const descriptor=Object.getOwnPropertyDescriptor(owner,name);
  if(descriptor){if(!Object.hasOwn(descriptor,'value'))deny();return descriptor.value;}
  owner=Object.getPrototypeOf(owner);
 }
 if(owner!==null)deny();
 return undefined;
}
export function validateTradingServiceHost(host){
 if(property(host,'credentialEncryptionKey')!==undefined)deny();
 for(const name of ['verifiedOwner','confirmCredentialBinding','authenticateCaller'])
  if(!callable(property(host,name)))deny();
 for(const name of ['protectedDexConnectionGateway','inferenceAccountGateway','platformFeeBackend','cexBrokerBackend']){
  const value=property(host,name);
  if(value!==undefined&&value!==null&&(typeof value!=='object'||types.isProxy(value)))deny();
 }
 return host;
}
export function snapshotTradingServiceOptions(value){
 const out=data(value,['path','ownerDeviceId','nativeHost','drivers','clock','adapterFactory','krakenCli','officialCliTools','delegatedAdapterFactory','publicMarkets','developmentInferenceAdapters','developmentLocalExecution']);
 if(typeof out.path!=='string'||out.path.length>4096||/[\x00-\x1f\x7f]/.test(out.path)||!isAbsolute(out.path)||
    typeof out.ownerDeviceId!=='string'||/^[A-Za-z0-9_.:-]{1,160}$/.exec(out.ownerDeviceId)?.[0]!==out.ownerDeviceId||!callable(out.clock))deny();
 for(const name of ['developmentInferenceAdapters','developmentLocalExecution']){
  if(out[name]===undefined)out[name]=false;
  if(out[name]!==false)throw Error(name==='developmentLocalExecution'?'TEE_PROTECTED_EXECUTION_REQUIRED':'TEE_PROTECTED_INFERENCE_REQUIRED');
 }
 for(const name of ['adapterFactory','delegatedAdapterFactory'])if(out[name]!==undefined&&!callable(out[name]))deny();
 const venues=['robinhood','binance','coinbase','bybit','bitget','kraken','lbank','okx','kucoin','uniswap','pancakeswap','aerodrome','curve','jupiter','raydium','hyperliquid'];
 out.drivers=Object.freeze(data(out.drivers===undefined?{}:out.drivers,venues));
 if(Object.values(out.drivers).some(value=>!callable(value)))deny();
 for(const name of ['krakenCli','officialCliTools']){
  if(out[name]===undefined)out[name]=null;
  if(out[name]!==null){
   const value=out[name];
   if(!value||typeof value!=='object'||types.isProxy(value))deny();
   const keys=Reflect.ownKeys(value);
   if(keys.length>32||keys.some(key=>typeof key!=='string'||['__proto__','prototype','constructor'].includes(key)))deny();
   out[name]=Object.freeze(data(value,keys));
  }
 }
 if(out.publicMarkets!==undefined&&(!out.publicMarkets||typeof out.publicMarkets!=='object'||types.isProxy(out.publicMarkets)))deny();
 validateTradingServiceHost(out.nativeHost);
 return Object.freeze(out);
}

// Captured software port integrity only; not native identity or attestation.
export function captureTradingServiceAuthentication(host){
 const original=property(host,'authenticateCaller'),owner=property(host,'verifiedOwner');
 if(!callable(original)||!callable(owner))deny();
 const port=pinGateway(host,['authenticateCaller','verifiedOwner'],'NATIVE_HOST_INTEGRATION_REQUIRED');let retired=false;
 const current=()=>{
  if(retired)deny();
  try{if(property(host,'authenticateCaller')!==original||property(host,'verifiedOwner')!==owner){retired=true;deny();}port.current();}
  catch{retired=true;deny();}
 };
 return Object.freeze({current,async invoke(session){current();try{return await port.invoke('authenticateCaller',session);}finally{current();}}});
}

// Software interface integrity only; independent runner admission remains required.
export function captureTradingServiceController(host){
 const failure=()=>{throw Error('AGENT_RUNTIME_NOT_CONFIGURED');};
 let controller,port;
 try{controller=property(host,'agentController');port=pinGateway(controller,['start','stop'],'AGENT_RUNTIME_NOT_CONFIGURED');}catch{failure();}
 let retired=false;
 const current=()=>{if(retired)failure();try{if(property(host,'agentController')!==controller)failure();port.current();}catch{retired=true;failure();}};
 return Object.freeze({current,async invoke(name,...args){current();try{return await port.invoke(name,...args);}finally{current();}}});
}

// Public signer-reference lookup only; never a signing interface or authority.
export function captureTradingSignerResolver(host){
 const failure=()=>{throw Error('CHAT_CONNECTIONS_REQUIRED');};let original;
 try{original=property(host,'resolveConnectedTradingSigner');if(original!==undefined&&(!callable(original)||types.isGeneratorFunction(original)))failure();}catch{failure();}
 const port=original===undefined?null:pinGateway(host,['resolveConnectedTradingSigner'],'CHAT_CONNECTIONS_REQUIRED');let retired=false;
 const current=()=>{if(retired)failure();try{if(property(host,'resolveConnectedTradingSigner')!==original)failure();if(port)port.current();}catch{retired=true;failure();}};
 return Object.freeze({current,async invoke(caller){current();try{return port?await port.invoke('resolveConnectedTradingSigner',caller):undefined;}finally{current();}}});
}

export function captureTradingChat(host){
 const failure=()=>{throw Error('BANKR_CONFIGURATION_REQUIRED');};let chat;const methods=new Map();
 try{chat=property(host,'bankrChat');if(!chat||typeof chat!=='object'||types.isProxy(chat))failure();
  for(const name of ['respond','propose','clear']){const value=property(chat,name);if(value!==undefined&&(!callable(value)||types.isGeneratorFunction(value)))failure();methods.set(name,value);}
 }catch{failure();}
 const port=pinGateway(chat,[...methods].filter(([,value])=>value!==undefined).map(([name])=>name),'BANKR_CONFIGURATION_REQUIRED');let retired=false;
 const current=()=>{if(retired)failure();try{if(property(host,'bankrChat')!==chat)failure();for(const [name,value]of methods)if(property(chat,name)!==value)failure();port.current();}catch{retired=true;failure();}};
 return Object.freeze({current,has(name){current();return methods.has(name)&&methods.get(name)!==undefined;},async invoke(name,...args){current();if(!methods.get(name))failure();try{return await port.invoke(name,...args);}finally{current();}}});
}

// Fixed public usage metadata only; never evaluate provider error hooks.
export function snapshotTradingChatAccess(error){
 const failure=()=>{throw Error('BANKR_UNAVAILABLE');};
 if(!error||typeof error!=='object'||types.isProxy(error))failure();
 const descriptor=Object.getOwnPropertyDescriptor(error,'access');if(!descriptor)return null;
 if(!Object.hasOwn(descriptor,'value'))failure();let out;
 try{out=data(descriptor.value,['reason','source','surface','resetAt','limit','used']);}catch{failure();}
 if(out.source!=='bankr'||out.surface!=='llm-gateway'||!['messages','rate','budget','credits','membership'].includes(out.reason))failure();
 for(const name of ['resetAt','limit','used'])if(Object.hasOwn(out,name)&&(!Number.isSafeInteger(out[name])||out[name]<0||name!=='resetAt'&&out[name]>1000000))failure();
 return Object.freeze(out);
}

export function captureTradingReadPort(host,name){
 const failure=()=>{throw Error('CHAT_DATA_UNAVAILABLE');};if(!['chatMarketRead','chatAccountData'].includes(name))failure();let original;
 try{original=property(host,name);if(original!==undefined&&(!callable(original)||types.isGeneratorFunction(original)))failure();}catch{failure();}
 const port=original===undefined?null:pinGateway(host,[name],'CHAT_DATA_UNAVAILABLE');let retired=false;
 const current=()=>{if(retired)failure();try{if(property(host,name)!==original)failure();if(port)port.current();}catch{retired=true;failure();}};
 return Object.freeze({current,available:port!==null,async invoke(...args){current();if(!port)failure();try{return await port.invoke(name,...args);}finally{current();}}});
}

// Availability metadata only; never authorization or proof of native enforcement.
export function captureTradingStatus(host){
 const failure=()=>{throw Error('BANKR_CONFIGURATION_REQUIRED');};const slots=[];
 const capture=(object,name)=>{let value;try{value=property(object,name);}catch{failure();}slots.push({object,name,value});return value;};
 const live=capture(host,'liveExecutionEnabled');if(live!==undefined&&typeof live!=='boolean')failure();
 const tx=capture(host,'chatTransactions'),chat=capture(host,'bankrChat'),controller=capture(host,'agentController');
 for(const value of [tx,chat,controller])if(value!==undefined&&value!==null&&(typeof value!=='object'||types.isProxy(value)))failure();
 const method=(object,name)=>{if(object===undefined||object===null)return false;const fn=capture(object,name);if(fn!==undefined&&(!callable(fn)||types.isGeneratorFunction(fn)))failure();return fn!==undefined;};
 const respond=method(chat,'respond'),propose=method(chat,'propose'),start=method(controller,'start'),stop=method(controller,'stop');
 const flags=Object.freeze({liveExecutionEnabled:live===true,ownerKeyUseAllowed:false,interpreterConfigured:respond||propose,agentRuntimeConfigured:start&&stop,transactionConfigured:live===true&&tx!==undefined&&tx!==null});let retired=false;
 const current=()=>{if(retired)failure();try{for(const slot of slots)if(property(slot.object,slot.name)!==slot.value)failure();}catch{retired=true;failure();}};
 return Object.freeze({flags,current});
}

export function captureTradingHistorySource(host){
 const failure=()=>{throw Error('VERIFIED_TRANSACTION_SOURCE_REQUIRED');};let source,port;
 try{source=property(host,'transactionHistorySource');if(source===undefined||source===null)return null;port=pinGateway(source,['readVerified'],'VERIFIED_TRANSACTION_SOURCE_REQUIRED');}catch{failure();}
 let retired=false;
 const current=()=>{if(retired)failure();try{if(property(host,'transactionHistorySource')!==source)failure();port.current();}catch{retired=true;failure();}};
 return Object.freeze({current,async read(caller,request){current();try{return await port.invoke('readVerified',caller,request);}finally{current();}}});
}

export function captureTradingStopInventory(host){
 return captureProtectedTradingOperation(host,'readStoppableConnections');
}

export function captureTradingPerformance(host){
 return captureProtectedTradingOperation(host,'readAgentTradePerformance');
}

export function captureTradingStopGateway(host,discovered){
 return captureProtectedTradingOperation(host,discovered?'stopDiscoveredConnection':'revokeTradingConnection');
}

export function captureTradingCexLink(host){
 return captureProtectedTradingOperations(host,['startExistingCexAccount','readExistingCexLinkStatus']);
}

export function captureTradingBindingEnrollment(host,isCex){
 const names=isCex?['verifyBinding','verifyEnrollmentPermissions','commitCexBinding']:['verifyBinding'];
 const gateway=captureProtectedTradingOperations(host,names);
 const confirmation=pinGateway(host,['confirmCredentialBinding'],'OWNER_DEVICE_CONFIRMATION_REQUIRED');
 const current=()=>{gateway.current();confirmation.current();};
 return Object.freeze({
  current,
  verify:(caller,binding)=>gateway.invoke('verifyBinding',caller,binding),
  confirm:request=>confirmation.invoke('confirmCredentialBinding',request),
  permissions:Object.freeze({verifyEnrollmentPermissions:command=>gateway.invoke('verifyEnrollmentPermissions',command)}),
  commit:command=>gateway.invoke('commitCexBinding',command),
 });
}

function captureProtectedTradingOperation(host,name){
 const {current,invoke}=captureProtectedTradingOperations(host,[name]);
 return Object.freeze({current,invoke:scope=>invoke(name,scope)});
}

function captureProtectedTradingOperations(host,names){
 const code='TEE_PROTECTED_EXECUTION_REQUIRED';
 let gateway,port;
 try{gateway=property(host,'protectedTradingGateway');port=pinGateway(gateway,names,code);}
 catch{throw Error(code);}
 let retired=false;
 const current=()=>{
  if(!retired)try{if(property(host,'protectedTradingGateway')===gateway){port.current();return;}}catch{}
  retired=true;
  throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
 };
 return Object.freeze({current,async invoke(name,...args){
  current();
  try{return await port.invoke(name,...args);}finally{current();}
 }});
}

// No protected native storage backend has accepted evidence yet. Never use the
// retired raw-key-export store or a caller Boolean as replacement admission.
export function requireProtectedTradingStorage(){
 throw Error('PROTECTED_TRADING_STORAGE_REQUIRED');
}

export function assertTradingLiveEnabled(host){
 try{if(property(host,'liveExecutionEnabled')!==true)throw Error();}
 catch{throw Error('LIVE_EXECUTION_DISABLED');}
}
