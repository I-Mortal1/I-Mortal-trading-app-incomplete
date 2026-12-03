import {requireAcceptedDeviceApprovalSigningProfile} from './treasury-jit-signing.mjs';
import {tradeExpiryAt,tradeExpiryOptions,validTradeExpiry} from '../../account-authentication-host/wwwroot/trade-expiry.mjs';
import {randomUUID} from 'node:crypto';
import {grantMessage} from './authority.mjs';
import {validDelegatedSigner} from './trading-delegation.mjs';
import catalog from '../../account-authentication-host/wwwroot/exchange-catalog.json' with {type:'json'};
import {approveAgentSession,validTradingMarket} from './agent-session-approval.mjs';
import {PlatformDexConnections} from './platform-dex-connections.mjs';
// Wire this into nativeHost.requestAgentTradingAuthorization. Browser selects only
// venue/network/mode/expiry. Native UI resolves signer, presents limits and signs through the linked 1Claw account. No owner-key grant signing.
export function createAgentDelegationOnboarding(options){
 requireAcceptedDeviceApprovalSigningProfile();
 const {service,platform,clock=Date.now}=options;
 if(!platform?.authenticateCaller||!platform.resolveTradingSigner||!platform.approveTradingScope||!platform.signTradingGrantViaOneClaw)throw Error('NATIVE_HOST_INTEGRATION_REQUIRED');
 const busy=new Set();
 const platformDex=platform.protectedDexConnectionGateway?new PlatformDexConnections({gateway:platform.protectedDexConnectionGateway,clock}):null;
 return async(session,{exchangeId,network,mode,market,marketRef,tradeExpiry='1h'})=>{
  const owner=await platform.authenticateCaller(session),profile=catalog.providers.find(x=>x.id===exchangeId);
  if(!owner?.accountId||!owner.agentId||!owner.ownerDeviceId||!owner.sessionId)throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
  if(!profile?.networks.includes(network)||!['paper','live'].includes(mode)||!validTradeExpiry(tradeExpiry)||!validTradingMarket(market)||(marketRef!==undefined&&!/^[a-f0-9]{64}$/.test(marketRef)))throw Error('INVALID_TRADING_GRANT');
  const lock=JSON.stringify([owner.accountId,owner.agentId,exchangeId,network]);if(busy.has(lock))throw Error('ONBOARDING_ALREADY_ACTIVE');busy.add(lock);let binding;
  try{
   await service.enroll(session);
   const delegatedSigner=await platform.resolveTradingSigner({...owner,exchangeId,network,mode,ownerPrivateKeyExportAllowed:false});
   if(!validDelegatedSigner(delegatedSigner))throw Error('DELEGATED_SIGNER_MISMATCH');
   let configuration=null;
   if(mode==='live'){
    const central=profile.category==='dex'&&platformDex;
    if((!central&&!platform.provisionAgentConnection)||['jupiter','raydium','hyperliquid'].includes(exchangeId))throw Error('DELEGATED_EXECUTION_NOT_CONFIGURED');
    const identity=central?Object.fromEntries(['accountId','agentId','ownerDeviceId','sessionId'].map(k=>[k,owner[k]])):owner;
    const request={...identity,exchangeId,network,market,marketRef,delegatedSigner,withdrawalsAllowed:false,ownerPrivateKeyExportAllowed:false};
    configuration=central?await platformDex.provisionAgentConnection(request):await platform.provisionAgentConnection(request);
    const pair={...identity,exchangeId,network,market,marketRef,configuration:structuredClone(configuration)};
    if(central){await platformDex.validateTradingPair({...pair,delegatedSigner});}
    else if(typeof platform.validateTradingPair!=='function'||await platform.validateTradingPair(pair)!==true)throw Error('TRADING_PAIR_UNVERIFIED');
   }
   const order=mode==='paper'||profile.category==='cex';
   const scope=await platform.approveTradingScope({exchangeId,network,mode,market,marketRef,kind:order?'limit-order':'swap',configuration,delegatedSigner,tradeExpiry,tradeExpiryOptions,authority:'trade-only',authorizationProvider:'1claw',appLoginAllowed:false});
   if(!scope)throw Error('OWNER_DEVICE_CONFIRMATION_REQUIRED');
   const current=await platform.authenticateCaller(session);
   if(!current||['accountId','agentId','ownerDeviceId','sessionId'].some(key=>current[key]!==owner[key]))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
   if(scope.market!==market||(marketRef!==undefined&&scope.marketRef!==marketRef)||scope.tradeExpiry!==tradeExpiry||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(scope.authorizationRef??''))throw Error('ONECLAW_USER_AUTHORIZATION_REQUIRED');
   const limits=order?{kind:'limit-order',market:scope.market,maxAmount:scope.maxAmount,maxNotional:scope.maxNotional,maxTotalNotional:scope.maxTotalNotional}:{kind:'swap',market:scope.market,wallet:configuration.wallet,chainId:configuration.chainId,tokenIn:configuration.tokenIn,tokenOut:configuration.tokenOut,maxInputUnits:scope.maxInputUnits,maxTotalInputUnits:scope.maxTotalInputUnits,maxSlippageBps:scope.maxSlippageBps};
   binding=await service.registerDelegationBinding(session,{exchangeId,network,mode,delegatedSigner,configuration});
   const now=clock(),grant={...limits,...(marketRef!==undefined?{marketRef}:{}),version:3,authorizationProvider:'1claw',authorizationRef:scope.authorizationRef,tradeExpiry,authority:'trade-only',mode,delegatedSigner,id:randomUUID(),accountId:owner.accountId,agentId:owner.agentId,ownerDeviceId:owner.ownerDeviceId,exchangeId,network,...binding,...(configuration?{executionRef:configuration.executionRef}:{}),issuedAt:now,expiresAt:tradeExpiryAt(now,tradeExpiry)};
   await approveAgentSession({platform,caller:owner,session,grant,clock});
   grant.signature=await platform.signTradingGrantViaOneClaw(session,grantMessage(grant),{delegatedSigner,authorizationRef:scope.authorizationRef,ownerPrivateKeyExportAllowed:false});
   return {grant,newBinding:true};
  }catch(error){if(binding)await service.revokeBinding(session,binding.credentialRef).catch(()=>{});throw error;}finally{busy.delete(lock);}
 };
}
