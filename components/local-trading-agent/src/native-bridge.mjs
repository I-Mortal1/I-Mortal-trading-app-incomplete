import {publicErrorCode} from './public-error-code.mjs';
import {requireAcceptedExchangeEgress} from './I_Mortal-provider-transport.mjs';
import {validTradingMarket} from './I_Mortal-trading-market-shape.mjs';
const reconnectErrors=new Set(['TRADING_AUTHORIZATION_REQUIRED']);
import {publicReply,publicTradingReply} from './public-native-reply.mjs';
import {snapshotNativeEnvelope} from './native-request-snapshot.mjs';
import {connectionErrorCode} from './connection-reliability.mjs';
import {allowsNativeSigningRequest} from './native-signing-route-policy.mjs';
import {isNativeWireId} from './native-wire-id.mjs';
import {existingCexLinkSetup} from '../../account-authentication-host/wwwroot/exchange-connection-routes.mjs';
import {validTradeExpiry} from '../../account-authentication-host/wwwroot/trade-expiry.mjs';
import exchangeCatalog from '../../account-authentication-host/wwwroot/exchange-catalog.json' with {type:'json'};

const approvedNetworks = new Map(exchangeCatalog.providers.map(({id,networks}) => [id,new Set(networks)]));
const knownExchangeScope = payload => typeof payload.exchangeId==='string'&&typeof payload.network==='string'&&
 approvedNetworks.get(payload.exchangeId)?.has(payload.network)===true;

// Native host calls this with the WebView's actual source origin and an already
// authenticated session. Neither value is taken from message payloads.
export function createNativeTradingHandler({service,nativeHost,allowedOrigin}){
 if(new URL(allowedOrigin).protocol!=='https:'||(!nativeHost?.requestTradingAuthorization&&!nativeHost?.requestAgentTradingAuthorization))throw new Error('TRUSTED_NATIVE_BRIDGE_CONFIGURATION_REQUIRED');
 const handle=async({sourceOrigin,session,message})=>{
  if(sourceOrigin!==allowedOrigin||message?.channel!=='imortal.trading.v1'||!isNativeWireId(message.id))return null;
  const response={channel:message.channel,id:message.id};
  try{
   if(Object.keys(message).some(k=>!['channel','id','method','payload'].includes(k)))throw Error('INVALID_NATIVE_REQUEST');
   const payload=message.payload??{};let result;
   if(!allowsNativeSigningRequest(message.method,message.payload))throw Error('SIGNING_ROUTE_REQUIRED');
   if((message.method==='connect'&&payload.mode==='paper'||message.method==='paper-order')&&!knownExchangeScope(payload))
    throw Error('INVALID_NATIVE_REQUEST');
   if(['connect','onboard'].includes(message.method)&&(payload.tradeExpiry!==undefined&&!validTradeExpiry(payload.tradeExpiry)
     ||payload.market!==undefined&&!validTradingMarket(payload.market)||payload.marketRef!==undefined&&!/^[a-f0-9]{64}$/.test(payload.marketRef)))throw Error('INVALID_TRADING_GRANT');
   if(message.method==='transaction-history'){
    if(Object.keys(payload).some(k=>k!=='page')||payload.page!==undefined&&(!Number.isSafeInteger(payload.page)||payload.page<1||payload.page>1000))throw Error('TRANSACTION_PAGE_REJECTED');
    result=await service.transactionHistory(session,payload);
    return {...response,ok:true,result:publicReply(result)};
   }
   if(['inference-account-status','inference-account-connect','inference-account-create','inference-account-disconnect'].includes(message.method)){
    const consent=message.method!=='inference-account-status';
    if(Object.keys(payload).some(k=>!['providerId',...(consent?['consent']:[])].includes(k))||!['bittensor','morpheus','akash','io-net','nosana','surplus'].includes(payload.providerId)||consent&&payload.consent!==true)throw Error('INFERENCE_ACCOUNT_CONSENT_REQUIRED');
    const methods={'inference-account-status':'inferenceAccountStatus','inference-account-connect':'inferenceAccountConnect','inference-account-create':'inferenceAccountCreate','inference-account-disconnect':'inferenceAccountDisconnect'};
    result=await service[methods[message.method]](session,payload);
    return {...response,ok:true,result};
   }
   if(['connect','onboard'].includes(message.method)&&(payload.tradeExpiry!==undefined||payload.market!==undefined)&&!nativeHost.requestAgentTradingAuthorization)throw Error('ONECLAW_USER_AUTHORIZATION_REQUIRED');
   if(['bankr-credits-history','bankr-credits-status','bankr-credits-review','bankr-credits-pay'].includes(message.method)){
    const allowed=['bankr-credits-history','bankr-credits-status'].includes(message.method)?[]:message.method==='bankr-credits-review'?['amountUsd']:['topupId','consent'];
    if(Object.keys(payload).some(k=>!allowed.includes(k))||message.method==='bankr-credits-review'&&(typeof payload.amountUsd!=='string'||!/^\d{1,4}(?:\.\d{1,2})?$/.test(payload.amountUsd)||Number(payload.amountUsd)<1||Number(payload.amountUsd)>1000)||message.method==='bankr-credits-pay'&&(!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(payload.topupId??'')||payload.consent!==true))throw Error('BANKR_CREDIT_INVALID_REQUEST');
    result=message.method==='bankr-credits-history'?await service.bankrCreditsHistory(session):message.method==='bankr-credits-status'?await service.bankrCreditsStatus(session):message.method==='bankr-credits-review'?await service.bankrCreditsReview(session,payload):await service.bankrCreditsPay(session,payload);
   }
   else if(message.method.startsWith('bankr-club-checkout-')){
    const actions={prepare:['plan'],fund:['checkoutId'],status:['checkoutId'],review:['checkoutId'],pay:['checkoutId','reviewId','consent'],cancel:['checkoutId'],history:[]};
    const action=message.method.slice('bankr-club-checkout-'.length),allowed=actions[action];
    if(!allowed||Object.keys(payload).some(k=>!allowed.includes(k))||action==='prepare'&&!['monthly','yearly'].includes(payload.plan)||allowed.includes('checkoutId')&&!(action==='status'&&payload.checkoutId===undefined)&&!(/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(payload.checkoutId??''))||action==='pay'&&(!(/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(payload.reviewId??''))||payload.consent!==true))throw Error('BANKR_CLUB_INVALID_REQUEST');
    result=await service['bankrClubCheckout'+action[0].toUpperCase()+action.slice(1)](session,payload);
   }
   else if(['bankr-club-status','bankr-club-quote'].includes(message.method)){
    if(Object.keys(payload).some(k=>message.method==='bankr-club-status'||k!=='plan')||(message.method==='bankr-club-quote'&&!['monthly','yearly'].includes(payload.plan)))throw Error('BANKR_CLUB_INVALID_REQUEST');
    result=message.method==='bankr-club-status'?await service.bankrClubStatus(session):await service.bankrClubQuote(session,payload);
   }
   else if(['bankr-account-begin','bankr-account-verify','bankr-account-resume','bankr-account-status','bankr-account-cancel'].includes(message.method)){
    const allowed=message.method==='bankr-account-begin'?['intent','email','consent']:message.method==='bankr-account-verify'?['flowId','code']:message.method==='bankr-account-status'?[]:['flowId'];
    if(Object.keys(payload).some(k=>!allowed.includes(k)))throw Error('BANKR_ACCOUNT_CONSENT_REQUIRED');
    const method={'bankr-account-begin':'bankrAccountBegin','bankr-account-verify':'bankrAccountVerify','bankr-account-resume':'bankrAccountResume','bankr-account-status':'bankrAccountStatus','bankr-account-cancel':'bankrAccountCancel'}[message.method];
    result=await service[method](session,payload);
   }
   else if(['chat-agent-start','chat-transaction-prepare','chat-transaction-execute'].includes(message.method)){
    const allowed=message.method==='chat-agent-start'?['selection']:message.method==='chat-transaction-prepare'?['intent']:['requestId'];
    if(Object.keys(payload).some(k=>!allowed.includes(k)))throw Error('CHAT_PLAN_INVALID');
    if(message.method==='chat-agent-start')result=await service.startExistingChatAgent(session,payload.selection);
    else if(message.method==='chat-transaction-prepare')result=await service.prepareChatTransaction(session,payload.intent);
    else {if(!isNativeWireId(payload.requestId))throw Error('CHAT_PLAN_INVALID');result=await service.executeChatTransaction(session,payload.requestId);}
   }
   else if(['bankr-chat-clear','bankr-status','bankr-chat','agent-start','agent-stop'].includes(message.method)){
    const allowed=['bankr-status','bankr-chat-clear'].includes(message.method)?[]:message.method==='bankr-chat'?['message']:['connectionId'];
    if(Object.keys(payload).some(key=>!allowed.includes(key)))throw Error('CHAT_PLAN_INVALID');
    if(message.method==='bankr-chat-clear')result=await service.clearBankrChat(session);
    else if(message.method==='bankr-status')result=await service.bankrStatus(session);
    else if(message.method==='bankr-chat'){if(typeof payload.message!=='string'||payload.message.length>2000)throw Error('CHAT_MESSAGE_INVALID');result=await service.bankrChat(session,payload.message);}
    else{if(!isNativeWireId(payload.connectionId))throw Error('CHAT_PLAN_INVALID');result=await service[message.method==='agent-start'?'startChatAgent':'stopChatAgent'](session,payload.connectionId);}
   }
   else if(message.method==='paper-quote'){requireAcceptedExchangeEgress();}
   else if(message.method==='enroll')result=await service.enroll(session);
   else if(['cex-link-existing','cex-link-status'].includes(message.method)){
    if(Object.keys(payload).length!==1||typeof payload.exchangeId!=='string'||!existingCexLinkSetup(payload.exchangeId))
     throw Error('INVALID_NATIVE_REQUEST');
    requireAcceptedExchangeEgress();
    result=message.method==='cex-link-existing'
     ?await service.linkExistingCexAccount(session,payload.exchangeId)
     :await service.existingCexLinkStatus(session,payload.exchangeId);
   }
   else if(message.method==='agent-stoppable-connections'){
    if(Object.keys(payload).length)throw Error('INVALID_NATIVE_REQUEST');
    result=await service.stoppableAgentConnections(session);
   }
   else if(message.method==='agent-trade-performance'){
    if(Object.keys(payload).length)throw Error('INVALID_NATIVE_REQUEST');
    result=await service.agentTradePerformance(session);
   }
   else if(message.method==='status')result=await service.status(session);
   else if(['disconnect','revoke'].includes(message.method)){
    if(Object.keys(payload).length!==1||!isNativeWireId(payload.connectionId))throw Error('INVALID_NATIVE_REQUEST');
    result=await service[message.method](session,payload.connectionId);
   }
   else if(message.method==='paper-order'){const payload=message.payload;if(Object.keys(payload).some(key=>!['exchangeId','network','intent'].includes(key)))throw new Error();result=await service.paperOrder(session,{exchangeId:payload.exchangeId,network:payload.network},payload.intent);}
   else if(message.method==='connect'&&message.payload?.mode==='paper'){const payload=message.payload;if(Object.keys(payload).some(key=>!['exchangeId','network','mode','tradeExpiry','market','marketRef'].includes(key)))throw new Error();if(nativeHost.requestAgentTradingAuthorization){let resumed;try{resumed=await service.reconnect(session,payload);}catch(error){if(publicErrorCode(error,reconnectErrors,null)!=='TRADING_AUTHORIZATION_REQUIRED')throw error;}if(resumed)result=resumed;else{const approval=await nativeHost.requestAgentTradingAuthorization(session,payload);if(approval?.grant?.version!==3||approval.grant.mode!=='paper'||(payload.tradeExpiry!==undefined&&approval.grant.tradeExpiry!==payload.tradeExpiry)||(payload.market!==undefined&&approval.grant.market!==payload.market)||(payload.marketRef!==undefined&&approval.grant.marketRef!==payload.marketRef)||approval.grant.exchangeId!==payload.exchangeId||approval.grant.network!==payload.network)throw Error('INVALID_TRADING_GRANT');try{result=await service.acceptTradingDelegation(session,approval.grant);}catch(error){if(approval.newBinding)await service.revokeBinding(session,approval.grant.credentialRef).catch(()=>{});throw error;}}}else result=await service.paperSession(session,{exchangeId:payload.exchangeId,network:payload.network});}
   else if(message.method==='onboard'||message.method==='connect'){
    requireAcceptedExchangeEgress();
    // Trusted native UI collects secrets, resolves pinned deployments, displays
    // limits and obtains a device signature. Browser only selects a venue/network.
    if(!knownExchangeScope(payload)||payload.mode!=='live'||(payload.authMethod!==undefined&&!['api-key','oauth','device-wallet'].includes(payload.authMethod))||Object.keys(payload).some(key=>!['exchangeId','network','mode','authMethod','tradeExpiry','market','marketRef'].includes(key)))throw new Error();
    if(message.method==='connect'&&service.reconnect){try{return {...response,ok:true,result:await service.reconnect(session,payload)};}catch(error){if(publicErrorCode(error,reconnectErrors,null)!=='TRADING_AUTHORIZATION_REQUIRED')throw error;}}
    const requestAuthorization=nativeHost.requestAgentTradingAuthorization??nativeHost.requestTradingAuthorization;
    const authorization=await requestAuthorization.call(nativeHost,session,{mode:'live',exchangeId:payload.exchangeId,network:payload.network,...(payload.tradeExpiry?{tradeExpiry:payload.tradeExpiry}:{}),...(payload.market?{market:payload.market}:{}),...(payload.marketRef?{marketRef:payload.marketRef}:{}),...(payload.authMethod?{authMethod:payload.authMethod}:{})});
    if(!authorization?.grant||(nativeHost.requestAgentTradingAuthorization&&authorization.grant.version!==3)||([2,3].includes(authorization.grant.version)&&authorization.grant.mode!=='live')||(payload.tradeExpiry!==undefined&&authorization.grant.tradeExpiry!==payload.tradeExpiry)||(payload.market!==undefined&&authorization.grant.market!==payload.market)||(payload.marketRef!==undefined&&authorization.grant.marketRef!==payload.marketRef)||authorization.grant.exchangeId!==payload.exchangeId||authorization.grant.network!==payload.network)throw new Error();
    try{result=[2,3].includes(authorization.grant.version)?await service.acceptTradingDelegation(session,authorization.grant):await service.connect(session,authorization.grant);}catch(error){if(authorization.newBinding===true&&service.revokeBinding)await service.revokeBinding(session,authorization.grant.credentialRef).catch(()=>{});throw error;}
   }else throw new Error();
   return {...response,ok:true,result};
  }catch(error){return {...response,ok:false,error:connectionErrorCode(error)};}
 };
 return async request=>{
  try{request=snapshotNativeEnvelope(request,{allowSession:true});}catch{return null;}
  const reply=await handle(request);
  if(reply===null)return null;
  try{return JSON.parse(JSON.stringify(publicTradingReply(reply,'imortal.trading.v1',request.message.id,request.message.method,request.message.payload)));}
  catch{return {channel:reply.channel,id:reply.id,ok:false,error:'NATIVE_PUBLIC_REPLY_REQUIRED'};}
 };
}
