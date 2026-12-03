import {types} from 'node:util';
import {inspectModelContent,pinModelCaller} from './model-content-inspection.mjs';
import {rejectAuthenticationCode,publicToolData} from './llm-auth-boundary.mjs';
import catalog from '../../account-authentication-host/wwwroot/exchange-catalog.json' with {type:'json'};
import {safeChatMessage,validateChatPlan} from '../../account-authentication-host/wwwroot/bankr-chat-intents.mjs';
// Bankr's documented text-only gateway. Never call its custodial wallet/agent
// execution endpoints or pass signer handles, account tokens or exchange keys.
function conversationConfigurationData(value,allowed,required){
 if(value===null||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))throw Error('BANKR_CONFIGURATION_REQUIRED');
 const descriptors=Object.getOwnPropertyDescriptors(value),names=Reflect.ownKeys(descriptors);
 if(names.some(name=>typeof name!=='string'||!allowed.includes(name))||required.some(name=>!Object.hasOwn(descriptors,name))||names.some(name=>!Object.hasOwn(descriptors[name],'value')||!descriptors[name].enumerable))throw Error('BANKR_CONFIGURATION_REQUIRED');
 const result=Object.create(null);
 for(const name of names)Object.defineProperty(result,name,{value:descriptors[name].value,enumerable:true});
 return Object.freeze(result);
}
export function createBankrInterpreter(options){
 const data=conversationConfigurationData(options,['completeModel','inspectConnection','model','privacy'],['completeModel','model']);
 const {completeModel,inspectConnection,model}=data,privacy=data.privacy===undefined?'private':data.privacy;
 if(typeof completeModel!=='function'||types.isProxy(completeModel)||(inspectConnection!==undefined&&(typeof inspectConnection!=='function'||types.isProxy(inspectConnection)))||typeof model!=='string'||!model||!['private','zdr'].includes(privacy))throw Error('BANKR_CONFIGURATION_REQUIRED');
 return Object.freeze({async propose(session,message){
  const identity=pinModelCaller(session),guarded=async task=>{identity.current();try{return await task();}finally{identity.current();}};
  message=rejectAuthenticationCode(safeChatMessage(message));
  await guarded(()=>inspectModelContent(inspectConnection,session,'user',message));
  let timer;let data;
  try{data=await Promise.race([Promise.resolve().then(()=>guarded(()=>completeModel(session,JSON.stringify({purpose:'proposal',model,privacy,messages:[
    {role:'system',content:'Translate the user request into one JSON object with action start, stop or status. Never execute anything. Status has only action. Start requires explicit paper/live mode, exchangeId, network and tradeExpiry (1h,2h,4h,8h,12h,1d,3d,1w,2w,1mo,2mo,3mo,6mo). Stop requires exchangeId, network, mode. Start also requires explicit market and limits: maxInputUnits/maxTotalInputUnits/maxSlippageBps, or maxNotional/maxTotalNotional with optional maxAmount. Limits must match an existing native-approved grant; do not infer units or amounts. Stop must omit tradeExpiry, market and limits. Do not invent missing mode, network, expiry, market or limits; return {"clarification":true} instead. No tools, shell, trades, signatures or secrets. Allowed venues and networks: '+JSON.stringify(catalog.providers.map(p=>({id:p.id,networks:p.networks})))},
    {role:'user',content:message}]})))),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('BANKR_UNAVAILABLE')),30000);})]);}finally{clearTimeout(timer);}
  data=publicToolData(data);
  let proposal;try{proposal=JSON.parse(data.choices[0].message.content);}catch{throw Error('CHAT_PLAN_INVALID');}
  await guarded(()=>inspectModelContent(inspectConnection,session,'model',proposal));
  if(proposal?.clarification===true&&Object.keys(proposal).length===1)return {clarification:true};
  return {proposal:validateChatPlan(proposal,catalog.providers),provider:'bankr'};
 }});
}
