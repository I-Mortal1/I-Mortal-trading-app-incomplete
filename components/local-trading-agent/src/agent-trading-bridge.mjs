import {pinGateway} from './pinned-gateway.mjs';
import {isProtectedTradingSession} from './trading-delegation.mjs';
import {connectionErrorCode} from './connection-reliability.mjs';
import {snapshotAgentEnvelope} from './native-request-snapshot.mjs';
import {publicTradingReply} from './public-native-reply.mjs';
import {isNativeWireId as uuid} from './native-wire-id.mjs';
import {types} from 'node:util';
const keys=(value,allowed)=>value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).every(key=>allowed.includes(key));
const agentMethods=new Set(['connect-trading','delegated-paper-order','limit-order','swap','order-status','cancel-order']);
function servicePorts(service){
 const deny=()=>{throw Error('TRADING_AUTHORIZATION_REQUIRED');};
 const names=['connectTradingAgent','delegatedPaperOrder','limitOrder','swap','orderStatus','cancelOrder'];
 const read=name=>{
  let owner=service;
  for(let depth=0;depth<16&&owner!==null;depth++){
   if(!owner||!['object','function'].includes(typeof owner)||types.isProxy(owner))deny();
   const d=Object.getOwnPropertyDescriptor(owner,name);
   if(d){if(!Object.hasOwn(d,'value')||typeof d.value!=='function'||types.isProxy(d.value))deny();return {owner,...d};}
   owner=Object.getPrototypeOf(owner);
  }
  if(owner!==null)deny();
  return null;
 };
 let closed=false,pins,port;
 try{pins=new Map(names.map(name=>[name,read(name)]));port=pinGateway(service,[...pins].filter(([,value])=>value!==null).map(([name])=>name),'TRADING_AUTHORIZATION_REQUIRED');}catch{closed=true;}
 const current=()=>{
  if(closed)deny();
  try{for(const [name,before]of pins){const after=read(name);if(before===null?after!==null:after===null||['owner','value','writable','enumerable','configurable'].some(k=>before[k]!==after[k]))deny();}port.current();}
  catch{closed=true;deny();}
 };
 const invoke=async(name,...args)=>{current();const pin=pins.get(name);if(!pin)deny();try{return await port.invoke(name,...args);}finally{current();}};
 Object.defineProperty(invoke,'current',{value:current});
 return Object.freeze(invoke);
}
// Separate inherited-pipe protocol for the future local AI agent. Never install
// this handler on a WebView or expose a listening port. Live actions use the same
// TradingConnectionService policy/budget/revocation checks as native app actions.
export function createAgentTradingHandler(options){
 if(!options||typeof options!=='object'||types.isProxy(options)||![Object.prototype,null].includes(Object.getPrototypeOf(options)))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
 const descriptors=Object.getOwnPropertyDescriptors(options),allowed=['service','nativeHost','getSession','allowedOrigin'];
 if(Reflect.ownKeys(descriptors).some(k=>typeof k!=='string'||!allowed.includes(k)||!Object.hasOwn(descriptors[k],'value')||!descriptors[k].enumerable))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
 const service=descriptors.service?.value,getSession=descriptors.getSession?.value;
 if(typeof getSession!=='function'||types.isProxy(getSession)||types.isGeneratorFunction(getSession))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
 const sessionPort=pinGateway(Object.freeze({getSession:Function.prototype.bind.call(getSession,undefined)}),['getSession'],'AUTHENTICATED_NATIVE_SESSION_REQUIRED');
 const invokeService=servicePorts(service);
 const handle=async(envelope,publication)=>{
  try{envelope=snapshotAgentEnvelope(envelope);}catch{return null;}
  if(!keys(envelope,['message'])||!keys(envelope.message,['channel','id','method','payload']))return null;
  const message=envelope.message;
  if(message.channel!=='imortal.agent.v1'||!uuid(message.id))return null;
  const response={channel:message.channel,id:message.id};
  try{
   if(message.method==='trading-session-begin'){
    if(!keys(message.payload,['grantId'])||!uuid(message.payload.grantId))throw Error('TRADING_AUTHORIZATION_REQUIRED');
    // I_Mortal: grant challenges also belong to the protected broker, not a
    // model-facing public session-minting protocol. No pending state allocated.
    throw Error('TRADING_AUTHORIZATION_REQUIRED');
   }
   if(message.method==='trading-session-complete'){
    if(!keys(message.payload,['challengeId','signature'])||!uuid(message.payload.challengeId))throw Error('TRADING_AUTHORIZATION_REQUIRED');
    // I_Mortal: no bearer minting/export through a model-facing pipe. This
    // endpoint stays denied until a non-exporting protected session broker is
    // implemented and independently accepted on all five platforms.
    throw Error('TRADING_AUTHORIZATION_REQUIRED');
   }
   // A model pipe must never inherit native owner/account authority. Owner
   // enrollment, consent and revocation controls use the separate native path.
   if(!agentMethods.has(message.method))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
   const session=await sessionPort.invoke('getSession');if(!isProtectedTradingSession(session))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
   publication.session=session;
   if(message.method==='connect-trading'){if(!keys(message.payload??{},[]))throw Error('INVALID_TRADING_GRANT');return {...response,ok:true,result:await invokeService('connectTradingAgent',session)};}
   if(message.method==='delegated-paper-order'){if(!keys(message.payload,['connectionId','intent'])||!uuid(message.payload.connectionId)||!keys(message.payload.intent,['id','market','side','amount','price']))throw Error('INVALID_TRADING_GRANT');return {...response,ok:true,result:await invokeService('delegatedPaperOrder',session,message.payload.connectionId,message.payload.intent)};}
   const payload=message.payload;
   if(!keys(payload,['connectionId','mode','intent','orderId'])||payload.mode!=='live'||!uuid(payload.connectionId))throw Error('INVALID_TRADING_GRANT');
   let result;
   if(message.method==='limit-order'){
    if(!keys(payload.intent,['id','market','side','amount','price'])||payload.orderId!==undefined)throw Error('INVALID_TRADING_GRANT');
    result=await invokeService('limitOrder',session,payload.connectionId,payload.intent);
   }else if(message.method==='swap'){
    if(!keys(payload.intent,['id','amountIn','slippageBps','deadline'])||payload.orderId!==undefined)throw Error('INVALID_TRADING_GRANT');
    result=await invokeService('swap',session,payload.connectionId,payload.intent);
   }else if(['order-status','cancel-order'].includes(message.method)){
    if(payload.intent!==undefined||typeof payload.orderId!=='string'||payload.orderId.length<1||payload.orderId.length>256)throw Error('INVALID_TRADING_GRANT');
    result=await invokeService(message.method==='order-status'?'orderStatus':'cancelOrder',session,payload.connectionId,payload.orderId);
   }else throw Error('INVALID_TRADING_GRANT');
   return {...response,ok:true,result};
  }catch(error){return {...response,ok:false,error:connectionErrorCode(error)};}
 };
 return async envelope=>{
  try{envelope=snapshotAgentEnvelope(envelope);}catch{return null;}
  const publication=Object.create(null);
  const reply=await handle(envelope,publication);
  if(reply===null)return null;
  if(Object.hasOwn(publication,'session')){
   try{
    const current=await sessionPort.invoke('getSession');
    if(!Object.is(current,publication.session)||!isProtectedTradingSession(current))
     return {channel:'imortal.agent.v1',id:reply.id,ok:false,error:'AUTHENTICATED_NATIVE_SESSION_REQUIRED'};
    invokeService.current();
   }
   catch{return {channel:'imortal.agent.v1',id:reply.id,ok:false,error:'AUTHENTICATED_NATIVE_SESSION_REQUIRED'};}
  }
  try{return JSON.parse(JSON.stringify(publicTradingReply(reply,'imortal.agent.v1',reply.id,envelope.message.method,envelope.message.payload)));}
  catch{return {channel:reply.channel,id:reply.id,ok:false,error:'NATIVE_PUBLIC_REPLY_REQUIRED'};}
 };
}
