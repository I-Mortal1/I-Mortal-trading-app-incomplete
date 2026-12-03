import {verifiedTradingOwner} from './trading-approval-key.mjs';
import {snapshotTradingServiceOptions,captureTradingServiceAuthentication,captureTradingServiceController,captureTradingSignerResolver,captureTradingChat,snapshotTradingChatAccess,captureTradingReadPort,captureTradingStatus,captureTradingHistorySource,captureTradingStopInventory,captureTradingPerformance,captureTradingStopGateway,captureTradingCexLink,captureTradingBindingEnrollment,snapshotProtectedBindingInput,requireProtectedTradingStorage,assertTradingLiveEnabled} from './I_Mortal-trading-service-options.mjs';
import {EncryptedTransactionHistory} from './transaction-history.mjs';
import {transactionRecord,verifiedSettlementIds} from './I_Mortal-transaction-record.mjs';
import {verifyProtectedEnrollmentPermissions,requireCurrentEnrollmentPermissions} from './protected-enrollment.mjs';
import {publicReply} from './public-native-reply.mjs';
import {snapshotAgentEnvelope} from './native-request-snapshot.mjs';
import {prepareCexBinding,projectCexBindingReceipt} from './cex-binding-record.mjs';
import {projectAgentTradePerformance} from './agent-trade-performance.mjs';
import {confirmsAgentGrantRetirement} from './agent-stop-receipt.mjs';
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {PlatformDexConnections} from './platform-dex-connections.mjs';
import {requireAcceptedExchangeEgress} from './I_Mortal-provider-transport.mjs';
import {TeeInferenceAccounts} from './tee-inference-accounts.mjs';
import {InferenceAccountConnections} from './inference-accounts.mjs';
import {BankrCredits} from './bankr-credits.mjs';
import {BankrClubCheckout} from './bankr-club-checkout.mjs';
import {BankrClubReader} from './bankr-club.mjs';
import {BankrAccountConnections} from './bankr-accounts.mjs';
import {ChatTransactionCoordinator} from './chat-transactions.mjs';
import {validateReadTool} from './bankr-conversation.mjs';
import {projectModelToolResult} from './model-tool-results.mjs';
import {validateConnectedAgentPlan,connectedAgentSelectionMatchesGrant} from '../../account-authentication-host/wwwroot/bankr-chat-intents.mjs';
import {AgentDelegationSessions,validTradingDelegation,validDelegatedSigner,isTradingSession} from './trading-delegation.mjs';
import {OfficialCliMarketData} from './official-cli-market.mjs';
import {PublicCexMarketData} from './public-cex-market.mjs';
import {KrakenCliPaperConnector} from './kraken-cli-paper.mjs';
import {connectionErrorCode} from './connection-reliability.mjs';
import {PaperAccount} from '../../account-authentication-host/wwwroot/paper-trading.mjs';
import catalog from '../../account-authentication-host/wwwroot/exchange-catalog.json' with {type:'json'};
import {DeviceTradingEnrollment} from './device-enrollment.mjs';
import {randomUUID} from 'node:crypto';
import {TradingStore,EncryptedCredentialStore,digest} from './storage.mjs';
import {DeviceGrantAuthority} from './authority.mjs';
import {LocalTradingAgent} from './runtime.mjs';
import {I_MortalCloseOnce} from './close-once.mjs';
import {I_MortalAccountLifecycle} from './account-lifecycle.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {I_MortalGrantSnapshot,I_MortalDelegationBindingSnapshot} from './grant-snapshot.mjs';
import {I_MortalLimitIntent,I_MortalSwapRequest} from './runtime-intent.mjs';
const cex=new Set(['robinhood','binance','coinbase','bybit','bitget','kraken','lbank','okx','kucoin']);
const dex=new Set(['uniswap','pancakeswap','aerodrome','curve','jupiter','raydium','hyperliquid']);
export const venues=Object.freeze([...cex,...dex]);
// Host this service inside a trusted native application, never expose it as an
// unauthenticated loopback HTTP server. Caller identity comes from native login.
export class TradingConnectionService {
 #closing;
 #accountLifecycle;
 #pendingAgentStops=new Map();
 #cexLinkSetups=new Map();
 #platformDex;#hostAuthentication;
 #history;#store;#vault;#authority;#runtime;#host;#drivers;#connections=new Map();#stopped=false;#clock;#enrollment;#paper=new Map();#krakenPaper=null;#officialMarkets=null;#publicMarkets;#agentSessions;#chatRuns=new Map();#chatTransactions;#bankrAccounts;#bankrClubCheckout;#bankrCredits;#ownerDevice;#inferenceAccounts;#inferenceDevelopment;#developmentLocalExecution;
 constructor(options){
  let {path,ownerDeviceId,nativeHost,drivers,clock,krakenCli,officialCliTools,publicMarkets,developmentInferenceAdapters,developmentLocalExecution}=snapshotTradingServiceOptions(options);
  requireProtectedTradingStorage();
  this.#hostAuthentication=captureTradingServiceAuthentication(nativeHost);
  this.#closing=new I_MortalCloseOnce();this.#accountLifecycle=new I_MortalAccountLifecycle();
  if(publicMarkets===undefined)publicMarkets=new PublicCexMarketData();
  if(typeof developmentLocalExecution!=='boolean')throw Error('TEE_PROTECTED_EXECUTION_REQUIRED');
  this.#developmentLocalExecution=developmentLocalExecution;Object.defineProperty(this,'usesDevelopmentLocalExecution',{value:developmentLocalExecution,writable:false,configurable:false});
  this.#platformDex=nativeHost.protectedDexConnectionGateway?new PlatformDexConnections({gateway:nativeHost.protectedDexConnectionGateway,clock}):null;
  if(typeof developmentInferenceAdapters!=='boolean')throw Error('TEE_PROTECTED_INFERENCE_REQUIRED');
  this.#inferenceDevelopment=developmentInferenceAdapters;Object.defineProperty(this,'usesDevelopmentInferenceAdapters',{value:developmentInferenceAdapters,writable:false,configurable:false});
  this.#ownerDevice=ownerDeviceId;this.#publicMarkets=publicMarkets;
  if(officialCliTools)this.#officialMarkets=new OfficialCliMarketData({...officialCliTools,authorizeSession:async session=>({...await this.#caller(session),deviceAuthenticated:true})});
  this.#chatTransactions=new ChatTransactionCoordinator({nativeHost,clock,transactionHistory:{record:(account,row)=>this.#history.record(account,row)}});
  this.#clock=clock;this.#host=nativeHost;this.#drivers=drivers;this.#store=new TradingStore(path);
  this.#history=new EncryptedTransactionHistory({store:this.#store,nativeHost,ownerDeviceId});this.#vault=new EncryptedCredentialStore({store:this.#store,keyProvider:nativeHost,ownerDeviceId});
  this.#inferenceAccounts=developmentInferenceAdapters?new InferenceAccountConnections({authenticate:session=>this.#authenticatedCaller(session),nativeHost,clock,storage:{
   load:async(caller,provider)=>{
    const row=this.#store.inferenceAccount(caller,provider);if(provider!=='nosana'||row?.status!=='connected')return row;
    const binding=await this.#vault.resolve(caller.accountId,row.credential_ref,'inference:'+provider);
    return {...row,expiresAt:binding.configuration?.expiresAt};
   },
   bindSigner:(caller,provider,signer)=>this.#store.bindInferenceSigner(caller,provider,signer),
   reserve:(caller,provider,attempt,kind)=>this.#store.reserveInferenceAccount(caller,provider,attempt,kind),
   save:async(caller,provider,attempt,{apiKey,kind,verified,metadata})=>{
    const current=this.#store.inferenceAccount(caller,provider);if(current?.attempt!==attempt||current.status!=='reserved')throw Error('INFERENCE_ACCOUNT_RECONCILIATION_REQUIRED');
    const binding=await this.#vault.register({accountId:caller.accountId,exchangeId:'inference:'+provider,network:'inference-account',credentials:{apiKey},configuration:{accountKind:kind,verified,...metadata}});
    this.#store.saveInferenceAccount(caller,provider,attempt,binding.credentialRef,verified);
   },
   uncertain:(caller,provider,attempt)=>this.#store.uncertainInferenceAccount(caller,provider,attempt),
   disconnect:(caller,provider)=>this.#store.disconnectInferenceAccount(caller,provider)
  }}):new TeeInferenceAccounts({authenticate:session=>this.#authenticatedCaller(session),gateway:nativeHost.inferenceAccountGateway??null});
  this.#bankrAccounts=new BankrAccountConnections({authenticate:session=>this.#authenticatedCaller(session),clock,storage:{
   load:caller=>this.#store.bankrAccount(caller),reserve:(caller,id)=>this.#store.reserveBankrAccount(caller,id),cancelReservation:(caller,id)=>this.#store.cancelBankrReservation(caller,id),
   save:async(caller,id,{apiKey,verified})=>{const binding=await this.#vault.register({accountId:caller.accountId,exchangeId:'bankr',network:'llm-gateway',credentials:{apiKey},configuration:{llmOnly:verified}});this.#store.saveBankrAccount(caller,id,binding.credentialRef,verified);}
  }});
  this.#bankrCredits=new BankrCredits({authenticate:s=>this.#authenticatedCaller(s),resolveCredential:c=>this.bankrAccountCredential(c),storage:this.#store,nativeHost,clock});
  this.#bankrClubCheckout=new BankrClubCheckout({authenticate:session=>this.#authenticatedCaller(session),resolveCredential:caller=>this.bankrAccountCredential(caller),storage:this.#store,nativeHost,funding:this.#chatTransactions,clock});
  this.#enrollment=new DeviceTradingEnrollment({nativeHost,ownerDeviceId,store:this.#store,clock});
  if(krakenCli)this.#krakenPaper=new KrakenCliPaperConnector({...krakenCli,authorizeSession:async session=>({...await this.#caller(session),deviceAuthenticated:true})});
  this.#authority=new DeviceGrantAuthority({ownerRegistry:nativeHost,store:this.#store,credentials:this.#vault,clock,requireAgentSessionApproval:!developmentLocalExecution});
  this.#agentSessions=new AgentDelegationSessions({lookupGrant:id=>this.#store.approvedGrantById(id),verifyGrant:(grant,sessionId)=>this.#authority.verifyGrant(grant,{accountId:grant.accountId,agentId:grant.agentId,ownerDeviceId:this.#ownerDevice,sessionId}),clock});
  this.#runtime=new LocalTradingAgent({authority:this.#authority,feeBackend:nativeHost.platformFeeBackend,brokerBackend:nativeHost.cexBrokerBackend,credentials:{inspect:async(account,ref,venue)=>{
   // Metadata-only until an independently accepted protected operation broker exists.
   // No local raw-credential, signer or provider-driver fallback.
   return this.#vault.inspect(account,ref,venue);
  }},transactionHistory:this.#history,journal:this.#store,clock});
 }
 async #authenticatedCaller(session){if(this.#stopped||isTradingSession(session))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');const caller=I_MortalCallerIdentity(await this.#hostAuthentication.invoke(session));this.#hostAuthentication.current();if(this.#stopped||!caller?.accountId||!caller.agentId||!caller.sessionId||caller.ownerDeviceId!==this.#ownerDevice)throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');this.#hostAuthentication.current();const owner=await verifiedTradingOwner(this.#host,caller);this.#hostAuthentication.current();if(this.#stopped)throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');if(owner?.revoked||owner?.hardwareVerified!==true||owner.walletOwner!==true)throw Error('VERIFIED_REGISTERED_DEVICE_REQUIRED');return caller;}
 async #caller(session){const caller=await this.#authenticatedCaller(session);if(this.#stopped)throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');await this.#enrollment.initialize(caller);if(this.#stopped)throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');return caller;}
 async registerDelegationBinding(session,selection){
  const {exchangeId,network,mode,delegatedSigner,configuration=null}=I_MortalDelegationBindingSnapshot(selection);
  if(mode==='live')requireAcceptedExchangeEgress();
  const profile=catalog.providers.find(x=>x.id===exchangeId);
  if(!profile?.networks.includes(network)||!['paper','live'].includes(mode)||!validDelegatedSigner(delegatedSigner))throw Error('INVALID_TRADING_GRANT');
  if(mode==='live'&&(!configuration||Object.keys(configuration).some(key=>!['executionRef','wallet','chainId','tokenIn','tokenOut'].includes(key))||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(configuration.executionRef??'')))throw Error('INVALID_TRADING_GRANT');
  const caller=await this.#caller(session);
  if(mode==='live'){
   if(profile.category==='dex'&&this.#platformDex){
    const identity=Object.fromEntries(['accountId','agentId','ownerDeviceId','sessionId'].map(k=>[k,caller[k]]));
    await this.#platformDex.validateDelegatedBinding({...identity,exchangeId,network,mode,delegatedSigner,configuration});
    const current=await this.#authenticatedCaller(session);
    if(Object.keys(identity).some(k=>current[k]!==identity[k]))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
   }else if((profile.category==='dex'&&!this.#developmentLocalExecution)||!this.#host.validateDelegatedBinding||await this.#host.validateDelegatedBinding({...caller,exchangeId,network,mode,delegatedSigner,configuration})!==true)throw Error('DELEGATED_EXECUTION_NOT_CONFIGURED');
  }
  if(mode==='paper'&&configuration!==null)throw Error('INVALID_TRADING_GRANT');
  // Store metadata only. Neither the owner key nor a 1Claw private key is accepted.
  await this.#requireChatCaller(session,caller);
  const binding=await this.#vault.register({accountId:caller.accountId,exchangeId,network,credentials:{},configuration:{mode,delegatedSigner,...(configuration?{remote:configuration}:{})}});
  await this.#requireChatCaller(session,caller);
  return binding;
 }
 async acceptTradingDelegation(session,grant){
  grant=I_MortalGrantSnapshot(grant);
  if(!validTradingDelegation(grant))throw Error('INVALID_TRADING_GRANT');
  const connection=await this.connect(session,grant);
  return this.#delegationResult(grant,connection);
 }
 #delegationResult(grant,result){
  return {...result,market:grant.market,...(grant.marketRef?{marketRef:grant.marketRef}:{}),mode:grant.mode,tradingAuthorized:true,appLoginAllowed:false,...(grant.mode==='paper'?{connected:false,exchangeConnected:false,deviceAuthenticated:true,engine:'delegated-paper',...this.#runtime.paperAccountSummary(grant)}:{})};
 }
 async transactionHistory(session,payload={}){
  payload=publicReply(payload);
  if(!payload||Array.isArray(payload)||Object.keys(payload).some(key=>key!=='page')||payload.page!==undefined&&(!Number.isSafeInteger(payload.page)||payload.page<1||payload.page>1000))throw Error('TRANSACTION_PAGE_REJECTED');
  payload=Object.freeze({page:payload.page??1});
  const source=captureTradingHistorySource(this.#host),caller=Object.freeze({...await this.#authenticatedCaller(session)});
  let sync='not-connected',more=false,verified=[];
  if(source){
   try{
    const batch=publicReply(await source.read(caller,payload));
    if(!batch||Object.keys(batch).sort().join(',')!=='accountId,hasMore,ownerDeviceId,transactions'||batch.accountId!==caller.accountId||batch.ownerDeviceId!==caller.ownerDeviceId||!Array.isArray(batch.transactions)||batch.transactions.length>50||typeof batch.hasMore!=='boolean')throw Error('TRANSACTION_SOURCE_SCOPE_REQUIRED');
    const records=batch.transactions.map(transactionRecord);
    if(new Set(records.map(row=>row.id)).size!==records.length)throw Error('TRANSACTION_SOURCE_SCOPE_REQUIRED');
    for(const row of records){await this.#requireChatCaller(session,caller);source.current();await this.#history.record(caller.accountId,row);}
    await this.#requireChatCaller(session,caller);source.current();sync='verified-source';more=batch.hasMore;verified=records;
   }catch{sync='unavailable';}
  }
  await this.#requireChatCaller(session,caller);
  const result=publicReply(await this.#history.read(caller.accountId,payload));
  await this.#requireChatCaller(session,caller);
  source?.current();
  const settlementIds=sync==='verified-source'?verifiedSettlementIds(verified,result.transactions):[];
  return {...result,hasMore:result.hasMore||more,synchronization:sync,verifiedSettlementIds:settlementIds};
 }
 async bankrCreditsHistory(session){return this.#bankrCredits.history(session);}
 async bankrCreditsStatus(session){return this.#bankrCredits.status(session);}
 async bankrCreditsReview(session,request){return this.#bankrCredits.review(session,request);}
 async bankrCreditsPay(session,request){return this.#bankrCredits.pay(session,request);}
 async bankrClubCheckoutPrepare(session,request){return this.#bankrClubCheckout.prepare(session,request);}
 async bankrClubCheckoutFund(session,request){return this.#bankrClubCheckout.fund(session,request);}
 async bankrClubCheckoutStatus(session,request){return this.#bankrClubCheckout.status(session,request);}
 async bankrClubCheckoutReview(session,request){return this.#bankrClubCheckout.review(session,request);}
 async bankrClubCheckoutPay(session,request){return this.#bankrClubCheckout.pay(session,request);}
 async bankrClubCheckoutCancel(session,request){return this.#bankrClubCheckout.cancel(session,request);}
 async bankrClubCheckoutHistory(session){return this.#bankrClubCheckout.history(session);}
 async bankrClubStatus(session){return new BankrClubReader({authenticate:s=>this.#authenticatedCaller(s),resolveCredential:c=>this.bankrAccountCredential(c)}).read(session);}
 async bankrClubQuote(session,request){return new BankrClubReader({authenticate:s=>this.#authenticatedCaller(s),resolveCredential:c=>this.bankrAccountCredential(c)}).read(session,request);}
 // Called by the native agent integration, never from an arbitrary browser event.
 async collectAgentInference(session,outputRef){
  if(!this.#inferenceDevelopment)return this.#inferenceAccounts.collect(session,outputRef);
  const caller=await this.#authenticatedCaller(session);
  const collector=this.#host.inferenceCollector;
  if(typeof collector?.collect!=='function')throw Error('PROTECTED_INFERENCE_COLLECTOR_NOT_CONFIGURED');
  return collector.collect(caller,outputRef);
 }
 // Native-only publication port: returns public offer status, never a key.
 async publishInferenceOffer(session,publicationRef){
  if(this.#inferenceDevelopment)throw Error('TEE_PROTECTED_INFERENCE_REQUIRED');
  return this.#inferenceAccounts.publish(session,publicationRef);
 }
 // Permanently retired credential-return API. A future native broker performs
 // a scoped operation inside its protected boundary; it never releases API keys.
 async inferenceSellerCredential(caller,provider){throw Error('PROTECTED_CREDENTIAL_OPERATION_REQUIRED');}
 async inferenceAccountStatus(session,request){return this.#inferenceAccounts.status(session,request);}
 async inferenceAccountConnect(session,request){return this.#inferenceAccounts.connect(session,request);}
 async inferenceAccountCreate(session,request){return this.#inferenceAccounts.create(session,request);}
 async inferenceAccountDisconnect(session,request){return this.#inferenceAccounts.disconnect(session,request);}
 async bankrAccountBegin(session,request){return this.#bankrAccounts.begin(session,request);}
 async bankrAccountVerify(session,request){return this.#bankrAccounts.verify(session,request);}
 async bankrAccountResume(session,request){return this.#bankrAccounts.resume(session,request);}
 async bankrAccountStatus(session){return this.#bankrAccounts.status(session);}
 async bankrAccountCancel(session,request){return this.#bankrAccounts.cancel(session,request);}
 async bankrAccountCredential(caller){throw Error('PROTECTED_CREDENTIAL_OPERATION_REQUIRED');}
 async linkExistingCexAccount(session,exchangeId){
  requireAcceptedExchangeEgress();
  if(!cex.has(exchangeId))throw Error('INVALID_NATIVE_REQUEST');
  const caller=await this.#authenticatedCaller(session),ticket=this.#accountLifecycle.observe(caller);
  const now=this.#clock();
  if(this.#stopped||!Number.isSafeInteger(now)||now<0||now>Number.MAX_SAFE_INTEGER-600000||
     !this.#accountLifecycle.current(ticket))throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
  for(const [key,setup] of this.#cexLinkSetups)if(setup.expiresAt<=now)this.#cexLinkSetups.delete(key);
  const key=JSON.stringify([caller.accountId,caller.ownerDeviceId,caller.sessionId,exchangeId]);
  const existing=this.#cexLinkSetups.get(key);
  if(existing){
   if(now<existing.checkedAt||!existing.setupRef||!this.#accountLifecycle.current(existing.ticket))
    throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
   existing.ports.current();
   return {exchangeId,setupStarted:true};
  }
  if(this.#cexLinkSetups.size>=128)throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
  const operation=new I_MortalBoundedOperation();
  try{
   const ports=captureTradingCexLink(this.#host);
   const command=Object.freeze({protocol:'imortal-native-cex-link-v1',requestId:randomUUID(),
    accountId:caller.accountId,ownerDeviceId:caller.ownerDeviceId,sessionId:caller.sessionId,exchangeId});
   // Reserve before invoking the port. A lost acknowledgement must not open another window.
   const reservation=Object.freeze({setupRef:null,checkedAt:now,expiresAt:now+600000,ticket,ports});
   this.#cexLinkSetups.set(key,reservation);
   const {value}=await operation.wait(()=>ports.invoke('startExistingCexAccount',command))
    .catch(()=>{throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');});
   const receipt=snapshotAgentEnvelope({message:value}).message;
   await operation.wait(()=>this.#requireChatCaller(session,caller));
   if(Object.keys(receipt).length!==3
      ||receipt.protocol!=='imortal-native-cex-link-started-v1'||receipt.commandDigest!==digest(command)
      ||typeof receipt.setupRef!=='string'||/^[a-f0-9]{64}$/.exec(receipt.setupRef)?.[0]!==receipt.setupRef
      ||receipt.setupRef==='0'.repeat(64))throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
   const checkedAt=this.#clock();
   if(this.#stopped||!this.#accountLifecycle.current(ticket)
      ||!Number.isSafeInteger(checkedAt)||checkedAt<now||checkedAt>=reservation.expiresAt
      ||this.#cexLinkSetups.get(key)!==reservation)
    throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
   ports.current();
   operation.assertCurrent();
   this.#cexLinkSetups.set(key,Object.freeze({...reservation,setupRef:receipt.setupRef,checkedAt}));
   return {exchangeId,setupStarted:true};
  }finally{operation.retire();}
 }
 async existingCexLinkStatus(session,exchangeId){
  requireAcceptedExchangeEgress();
  if(!cex.has(exchangeId))throw Error('INVALID_NATIVE_REQUEST');
  const caller=await this.#authenticatedCaller(session);
  const key=JSON.stringify([caller.accountId,caller.ownerDeviceId,caller.sessionId,exchangeId]);
  const setup=this.#cexLinkSetups.get(key),now=this.#clock();
  if(this.#stopped||!setup||!Number.isSafeInteger(now)||now<setup.checkedAt||!this.#accountLifecycle.current(setup.ticket))
   throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
  if(setup.expiresAt<=now){this.#cexLinkSetups.delete(key);return {exchangeId,status:'expired'};}
  if(!setup.setupRef)throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
  const operation=new I_MortalBoundedOperation();
  try{
   const {ports}=setup;
   const command=Object.freeze({protocol:'imortal-native-cex-link-status-v1',requestId:randomUUID(),
    accountId:caller.accountId,ownerDeviceId:caller.ownerDeviceId,sessionId:caller.sessionId,
    exchangeId,setupRef:setup.setupRef});
   const {value}=await operation.wait(()=>ports.invoke('readExistingCexLinkStatus',command))
    .catch(()=>{throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');});
   const receipt=snapshotAgentEnvelope({message:value}).message;
   await operation.wait(()=>this.#requireChatCaller(session,caller));
   const checkedAt=this.#clock();
   if(this.#stopped||this.#cexLinkSetups.get(key)!==setup||!this.#accountLifecycle.current(setup.ticket)
      ||!Number.isSafeInteger(checkedAt)||checkedAt<now||checkedAt>=setup.expiresAt
      ||Object.keys(receipt).length!==3||receipt.protocol!=='imortal-native-cex-link-status-result-v1'
      ||receipt.commandDigest!==digest(command)||!['pending','expired','linked'].includes(receipt.status))
    throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
   ports.current();
   operation.assertCurrent();
   if(receipt.status!=='pending')this.#cexLinkSetups.delete(key);
   else this.#cexLinkSetups.set(key,Object.freeze({...setup,checkedAt}));
   return {exchangeId,status:receipt.status};
  }finally{operation.retire();}
 }
 async stoppableAgentConnections(session){
  const caller=await this.#authenticatedCaller(session),ticket=this.#accountLifecycle.observe(caller);
  const operation=new I_MortalBoundedOperation();
  try{
   const port=captureTradingStopInventory(this.#host);
   const scope=Object.freeze({requestId:randomUUID(),accountId:caller.accountId,agentId:caller.agentId,
    ownerDeviceId:caller.ownerDeviceId,sessionId:caller.sessionId});
   const {value}=await operation.wait(()=>port.invoke(scope));
   const inventory=snapshotAgentEnvelope({message:value}).message;
   await operation.wait(()=>this.#requireChatCaller(session,caller));
   const now=this.#clock();
   if(this.#stopped||!this.#accountLifecycle.current(ticket)||Object.keys(inventory).length!==3
      ||inventory.scopeDigest!==digest(scope)||!Number.isSafeInteger(inventory.observedAt)
      ||!Number.isSafeInteger(now)||inventory.observedAt<0||now<inventory.observedAt
      ||now-inventory.observedAt>5000||!Array.isArray(inventory.connections))
    throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
   port.current();
   operation.assertCurrent();
   return inventory.connections;
  }finally{operation.retire();}
 }
 async agentTradePerformance(session){
  requireAcceptedExchangeEgress();
  const caller=await this.#authenticatedCaller(session);
  const ticket=this.#accountLifecycle.observe(caller);
  const operation=new I_MortalBoundedOperation();
  try{
   const port=captureTradingPerformance(this.#host);
   const scope=Object.freeze({requestId:randomUUID(),accountId:caller.accountId,agentId:caller.agentId,
    ownerDeviceId:caller.ownerDeviceId,sessionId:caller.sessionId});
   const {value}=await operation.wait(()=>port.invoke(scope));
   const ledger=snapshotAgentEnvelope({message:value}).message;
   await operation.wait(()=>this.#requireChatCaller(session,caller));
   if(this.#stopped||!this.#accountLifecycle.current(ticket))
    throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
   const performance=projectAgentTradePerformance(scope,ledger,this.#clock()).performance;
   if(this.#stopped||!this.#accountLifecycle.current(ticket))
    throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
   port.current();
   operation.assertCurrent();
   return performance;
  }finally{operation.retire();}
 }
 async bankrStatus(session){
  const status=captureTradingStatus(this.#host),resolver=captureTradingSignerResolver(this.#host);
  const caller=Object.freeze({...await this.#authenticatedCaller(session)}),signer=await resolver.invoke(caller);
  await this.#requireChatCaller(session,caller);
  const connections=await this.status(session);
  await this.#requireChatCaller(session,caller);
  resolver.current();status.current();return {...status.flags,oneclawConnected:validDelegatedSigner(signer),connections};
 }
 async clearBankrChat(session){
  let chat;try{chat=captureTradingChat(this.#host);if(!chat.has('clear'))throw Error();}catch{throw Error('CHAT_DATA_UNAVAILABLE');}
  const operation=new I_MortalBoundedOperation();
  try{
   let caller;
   try{caller=Object.freeze({... (await operation.wait(()=>this.#authenticatedCaller(session))).value});}catch{throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');}
   try{await operation.waitVoid(()=>chat.invoke('clear',caller));}catch{throw Error('CHAT_DATA_UNAVAILABLE');}
   try{await operation.wait(()=>this.#requireChatCaller(session,caller));}catch{throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');}
   try{chat.current();operation.assertCurrent();}catch{throw Error('CHAT_DATA_UNAVAILABLE');}
   return {cleared:true};
  }finally{operation.retire();}
 }
 async #requireChatCaller(session,expected){
  const current=await this.#authenticatedCaller(session);
  if(['accountId','agentId','sessionId','ownerDeviceId'].some(key=>current[key]!==expected[key]))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
  return current;
 }
 async bankrChat(session,message){
  const chat=captureTradingChat(this.#host),caller=Object.freeze({...await this.#authenticatedCaller(session)});
  try{
   let result;
   if(chat.has('respond'))result=await chat.invoke('respond',Object.freeze({...caller}),message,{read:(name,args)=>this.#chatReadBound(session,name,args,caller)});
   else if(chat.has('propose'))result=await chat.invoke('propose',Object.freeze({...caller}),message);
   else throw Error('BANKR_CONFIGURATION_REQUIRED');
   result=publicReply(result);await this.#requireChatCaller(session,caller);
   chat.current();return {...result,hasExecutionAuthority:false};
  }catch(error){chat.current();const access=snapshotTradingChatAccess(error);if(access){await this.#requireChatCaller(session,caller);chat.current();return {access,provider:'bankr',hasExecutionAuthority:false};}throw Error('BANKR_UNAVAILABLE');}
  throw Error('BANKR_CONFIGURATION_REQUIRED');
 }
 async chatRead(session,name,args){
  const caller=Object.freeze({...await this.#authenticatedCaller(session)});
  return this.#chatReadBound(session,name,args,caller);
 }
 async #chatReadBound(session,name,args,caller){
  args=validateReadTool(name,args);const port=['market_search','market_history','account_data'].includes(name)?captureTradingReadPort(this.#host,name==='account_data'?'chatAccountData':'chatMarketRead'):null;await this.#requireChatCaller(session,caller);
  const result=await this.#chatReadData(session,name,args,caller,port);
  await this.#requireChatCaller(session,caller);
  port?.current();return result;
 }
 async #chatReadData(session,name,args,caller,port){
  if(name==='agent_status')return this.bankrStatus(session);
  if(name==='trade_status')return this.orderStatus(session,args.connectionId,args.orderId);
  if(name==='market_search'||name==='market_history'){
   if(!port.available)return {available:false,message:'Market data provider not configured.'};
   return projectModelToolResult(name,args,await port.invoke(name,args));
  }
  if(!port.available)return {available:false,section:args.section,message:'Verified account analytics are not connected. No balance or PnL is assumed.'};
  const data=projectModelToolResult(name,args,await port.invoke(Object.freeze({...caller}),args.section));
  if(data?.available!==true)return {available:false,section:args.section,message:'Verified account data unavailable.'};
  const pick=(row,fields)=>Object.fromEntries(fields.filter(k=>typeof row?.[k]==='string'&&row[k].length<=256||typeof row?.[k]==='number'&&Number.isFinite(row[k])||row?.[k]===null).map(k=>[k,row[k]]));
  const result={available:true,section:args.section,...pick(data,['source','observedAt','currency','totalValue','realized','unrealized','total','percentage','period','averageCost'])};
  if(args.section==='balances')result.assets=(Array.isArray(data.assets)?data.assets:[]).slice(0,30).map(row=>pick(row,['network','asset','symbol','balance','value']));
  if(args.section==='transactions')result.transactions=(Array.isArray(data.transactions)?data.transactions:[]).slice(0,30).map(row=>pick(row,['reference','type','status','asset','amount','network','createdAt']));
  return result;
 }
 async startExistingChatAgent(session,selection){
  selection=validateConnectedAgentPlan(selection,catalog.providers);if(selection.action!=='start')throw Error('CHAT_PLAN_INVALID');
  if(selection.mode!=='paper')requireAcceptedExchangeEgress();
  const resolver=captureTradingSignerResolver(this.#host);
  const operation=new I_MortalBoundedOperation();
  try{
   let caller,signer;
   try{caller=Object.freeze({... (await operation.wait(()=>this.#caller(session))).value});}catch{throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');}
   try{signer=(await operation.wait(()=>resolver.invoke(caller))).value;}catch{throw Error('CHAT_CONNECTIONS_REQUIRED');}
   if(!validDelegatedSigner(signer))throw Error('CHAT_CONNECTIONS_REQUIRED');
   for(const [id,entry] of this.#connections){const grant=entry.grant;
    if(entry.caller.accountId!==caller.accountId||entry.caller.agentId!==caller.agentId||grant.version!==3||!connectedAgentSelectionMatchesGrant(selection,grant)||digest(grant.delegatedSigner)!==digest(signer))continue;
    let verified;
    try{verified=(await operation.wait(()=>this.#authority.verifyGrant(grant,caller))).value;}catch{throw Error('TRADING_AUTHORIZATION_REQUIRED');}
    if(verified!==true)continue;
    try{await operation.wait(()=>this.#requireChatCaller(session,caller));}catch{throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');}
    if(this.#connections.get(id)!==entry||!connectedAgentSelectionMatchesGrant(selection,grant))throw Error('TRADING_AUTHORIZATION_REQUIRED');
    operation.assertCurrent();
    // Hand off only while current; startChatAgent owns its separate bounded
    // launch/publication checks, single-flight reservation and retirement.
    resolver.current();return this.startChatAgent(session,id,selection);
   }
   throw Error('CHAT_CONNECTIONS_REQUIRED');
  }finally{operation.retire();}
 }
 async prepareChatTransaction(session,intent){if(!this.#developmentLocalExecution)throw Error('TEE_PROTECTED_EXECUTION_REQUIRED');await this.#caller(session);return this.#chatTransactions.prepare(session,intent);}
 async executeChatTransaction(session,requestId){if(!this.#developmentLocalExecution)throw Error('TEE_PROTECTED_EXECUTION_REQUIRED');await this.#caller(session);return this.#chatTransactions.execute(session,requestId);}
 async startChatAgent(session,connectionId,expectedSelection=null){
  if(this.#connections.get(connectionId)?.grant.mode!=='paper')requireAcceptedExchangeEgress();
  const controller=captureTradingServiceController(this.#host),resolver=captureTradingSignerResolver(this.#host);
  const selection=expectedSelection===null?null:validateConnectedAgentPlan(expectedSelection,catalog.providers);
  const requestOperation=new I_MortalBoundedOperation();
  try{
  if(this.#connections.get(connectionId)?.grant.mode!=='paper')assertTradingLiveEnabled(this.#host);
  if(this.#stopped)throw Error('TRADING_STOPPED');
  let caller;
  try{caller=Object.freeze({... (await requestOperation.wait(()=>this.#caller(session))).value});}catch{throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');}
  const entry=this.#connections.get(connectionId),grant=entry?.grant;
  if(!entry||entry.caller.accountId!==caller.accountId||entry.caller.agentId!==caller.agentId||grant.version!==3||!validTradingDelegation(grant))throw Error('TRADING_AUTHORIZATION_REQUIRED');
  if(selection&&!connectedAgentSelectionMatchesGrant(selection,grant))throw Error('TRADING_AUTHORIZATION_REQUIRED');
  try{if((await requestOperation.wait(()=>this.#authority.verifyGrant(grant,caller))).value!==true)throw Error();}catch{throw Error('TRADING_AUTHORIZATION_REQUIRED');}
  let signer;
  try{signer=(await requestOperation.wait(()=>resolver.invoke(caller))).value;}catch{throw Error('CHAT_CONNECTIONS_REQUIRED');}
  if(!validDelegatedSigner(signer)||digest(signer)!==digest(grant.delegatedSigner))throw Error('CHAT_CONNECTIONS_REQUIRED');
  if(grant.mode==='live'){
   try{await requestOperation.waitVoid(()=>this.#runtime.checkFeeAuthorization(connectionId,caller));}catch{throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');}
  }
  controller.current();
  // The trusted runner receives grant identity, never wallet secrets. It must
  // obtain its short-lived session through the existing 1Claw challenge flow.
  // Retain even rejected/uncertain starts so a retry cannot launch duplicates.
  let launchOperation=null;
  if(!this.#chatRuns.has(grant.id)){
   launchOperation=new I_MortalBoundedOperation();
   this.#chatRuns.set(grant.id,(async()=>{
   const operation=launchOperation;
   try{
    await operation.wait(()=>this.#requireChatCaller(session,caller));
    if((await operation.wait(()=>this.#authority.verifyGrant(grant,caller))).value!==true)throw Error();
    if(this.#connections.get(connectionId)!==entry||selection&&!connectedAgentSelectionMatchesGrant(selection,grant))throw Error('TRADING_AUTHORIZATION_REQUIRED');
    requestOperation.assertCurrent();
    const result=publicReply((await operation.wait(()=>{resolver.current();if(grant.mode==='live')assertTradingLiveEnabled(this.#host);return controller.invoke('start',Object.freeze({accountId:caller.accountId,agentId:caller.agentId,grantId:grant.id,connectionId,exchangeId:grant.exchangeId,network:grant.network,mode:grant.mode,expiresAt:grant.expiresAt}));})).value);
    if(!result||Object.keys(result).sort().join(',')!=='grantId,mode,started'||result.started!==true||result.grantId!==grant.id||result.mode!==grant.mode)throw Error();
    if((await operation.wait(()=>this.#authority.verifyGrant(grant,caller))).value!==true)throw Error();
    await operation.wait(()=>this.#requireChatCaller(session,caller));operation.assertCurrent();
    return Object.freeze({started:true,grantId:grant.id,connectionId,mode:grant.mode,exchangeId:grant.exchangeId,expiresAt:grant.expiresAt});
   }catch{throw Error('AGENT_START_UNCONFIRMED');}finally{operation.retire();}
   })());
  }
  const publication=requestOperation;
  try{
   const result=(await publication.wait(()=>this.#chatRuns.get(grant.id))).value;
   await publication.wait(()=>this.#requireChatCaller(session,caller));
   if((await publication.wait(()=>this.#authority.verifyGrant(grant,caller))).value!==true)throw Error();
   if(this.#connections.get(connectionId)!==entry||selection&&!connectedAgentSelectionMatchesGrant(selection,grant))throw Error('TRADING_AUTHORIZATION_REQUIRED');
   if(grant.mode==='live')assertTradingLiveEnabled(this.#host);resolver.current();controller.current();publication.assertCurrent();return result;
  }catch{launchOperation?.retire();throw Error('AGENT_START_UNCONFIRMED');}
  }finally{requestOperation.retire();}
 }
 async stopChatAgent(session,connectionId){
  let controller=null;try{controller=captureTradingServiceController(this.#host);}catch{}
  const operation=new I_MortalBoundedOperation();
  try{
   let caller;
   try{caller=Object.freeze({... (await operation.wait(()=>this.#caller(session))).value});}catch{throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');}
   const pending=this.#pendingAgentStops.get(connectionId);
   const entry=pending?.entry??this.#connections.get(connectionId);
   if(!entry){
    const port=captureTradingStopGateway(this.#host,true);
    const ticket=this.#accountLifecycle.observe(caller);
    const command=Object.freeze({requestId:randomUUID(),accountId:caller.accountId,agentId:caller.agentId,
     ownerDeviceId:caller.ownerDeviceId,sessionId:caller.sessionId,connectionId});
    const {value}=await operation.wait(()=>port.invoke(command));
    const receipt=snapshotAgentEnvelope({message:value}).message;
    await operation.wait(()=>this.#requireChatCaller(session,caller));
    if(this.#stopped||!this.#accountLifecycle.current(ticket)||Object.keys(receipt).length!==5
       ||receipt.protocol!=='imortal-discovered-agent-stop-v1'||receipt.commandDigest!==digest(command)
       ||receipt.authorizationRevoked!==true||receipt.exchangeDisconnected!==true
       ||typeof receipt.processStopped!=='boolean')throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
    port.current();
    operation.assertCurrent();
    return {connectionId,authorizationRevoked:true,exchangeDisconnected:true,processStopped:receipt.processStopped};
   }
   if(!entry||entry.caller.accountId!==caller.accountId||entry.caller.agentId!==caller.agentId
      ||entry.caller.ownerDeviceId!==caller.ownerDeviceId||pending?.running)throw Error('TRADING_AUTHORIZATION_REQUIRED');
   // Reserve the stop before revocation yields. Keep uncertain stops visible
   // for reconciliation even if revocation removed the local connection.
   const state=pending??{entry,running:false,authorizationRevoked:false,exchangeDisconnected:false,processStopped:false};
   state.running=true;
   this.#pendingAgentStops.set(connectionId,state);
   try{
   if(!pending){
    try{await operation.wait(()=>this.revoke(session,connectionId));}catch{throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');}
    state.authorizationRevoked=true;
   }
   if(!state.authorizationRevoked)throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
   try{await operation.wait(()=>this.#requireChatCaller(session,caller));}catch{throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');}
   let exchangePort;
   const disconnectExchange=async()=>{
    if(state.exchangeDisconnected||entry.grant.mode==='paper')return true;
    const linkOperation=new I_MortalBoundedOperation();
    try{
     exchangePort=captureTradingStopGateway(this.#host,false);
     const command=Object.freeze({protocol:'imortal-agent-stop-v1',requestId:randomUUID(),
       accountId:caller.accountId,agentId:caller.agentId,ownerDeviceId:caller.ownerDeviceId,
       sessionId:caller.sessionId,grantId:entry.grant.id,connectionId,exchangeId:entry.grant.exchangeId,
       network:entry.grant.network});
     const {value}=await linkOperation.wait(()=>exchangePort.invoke(command));
     return confirmsAgentGrantRetirement(command,value);
    }catch{return false;}finally{linkOperation.retire();}
   };
   const stopWorker=async()=>{
    if(state.processStopped)return true;
    const shutdown=new I_MortalBoundedOperation();
    try{return (await shutdown.wait(()=>controller?.invoke('stop',Object.freeze({accountId:caller.accountId,agentId:caller.agentId,grantId:entry.grant.id})))).value===true;}
    catch{return false;}finally{shutdown.retire();}
   };
   let [exchangeDisconnected,processStopped]=await Promise.all([disconnectExchange(),stopWorker()]);
   try{await operation.wait(()=>this.#requireChatCaller(session,caller));operation.assertCurrent();}catch{throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');}
   try{exchangePort?.current();}catch{exchangeDisconnected=false;}
   // Late host drift cannot publish confirmed worker shutdown. Revocation remains separate.
   try{controller?.current();}catch{processStopped=false;}
   state.exchangeDisconnected=exchangeDisconnected;state.processStopped=processStopped;
   if(exchangeDisconnected&&processStopped)this.#pendingAgentStops.delete(connectionId);
   // Local retirement blocks this worker. Only the protected receipt
   // confirms a live grant is durably retired and disconnected.
   if(!exchangeDisconnected)throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
   return {authorizationRevoked:true,processStopped,connectionId,exchangeDisconnected};
   }finally{state.running=false;}
  }finally{operation.retire();}
 }
 async beginTradingAgentSession(grantId){if(this.#stopped)throw Error('TRADING_AUTHORIZATION_REQUIRED');const result=await this.#agentSessions.begin(grantId);if(this.#stopped)throw Error('TRADING_AUTHORIZATION_REQUIRED');return result;}
 async completeTradingAgentSession(challengeId,signature){if(this.#stopped)throw Error('TRADING_AUTHORIZATION_REQUIRED');const result=await this.#agentSessions.complete(challengeId,signature);if(this.#stopped)throw Error('TRADING_AUTHORIZATION_REQUIRED');return result;}
 async connectTradingAgent(session){
  if(this.#stopped)throw Error('TRADING_STOPPED');
  const authenticated=await this.#agentSessions.authenticate(session);
  const caller=Object.freeze({...authenticated.caller}),grant=I_MortalGrantSnapshot(authenticated.grant);
  if(grant.mode!=='paper')requireAcceptedExchangeEgress();
  if(this.#stopped)throw Error('TRADING_STOPPED');
  const ticket=this.#accountLifecycle.begin(caller);
  const connection=await this.#runtime.connect(grant,caller);
  if(this.#stopped||!this.#accountLifecycle.current(ticket)){
   try{await new I_MortalCloseOnce().run({retire:[],disconnect:()=>[()=>this.#runtime.disconnect(connection.connectionId,caller)],finalize:()=>{}});}catch{}
   throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
  }
  this.#connections.set(connection.connectionId,Object.freeze({caller,grant}));
  return this.#delegationResult(grant,connection);
 }
 async #executionCaller(session,connectionId,mode='live'){
  const entry=this.#connections.get(connectionId);
  if([2,3].includes(entry?.grant.version)&&entry.grant.mode!==mode)throw Error('TRADING_MODE_MISMATCH');
  if(!isTradingSession(session))return this.#caller(session);
  const {caller,grant}=await this.#agentSessions.authenticate(session);
  if(!entry||entry.grant.id!==grant.id||grant.mode!==mode)throw Error('TRADING_AUTHORIZATION_REQUIRED');
  return caller;
 }
 async delegatedPaperOrder(session,connectionId,intent){
  intent=I_MortalLimitIntent(intent);
  const caller=await this.#executionCaller(session,connectionId,'paper');
  const entry=this.#connections.get(connectionId);
  if(!entry||entry.grant.mode!=='paper'||entry.caller.accountId!==caller.accountId||entry.caller.agentId!==caller.agentId||entry.caller.ownerDeviceId!==caller.ownerDeviceId)throw Error('UNKNOWN_AGENT_CONNECTION');
  const result=await this.#runtime.limitOrder(connectionId,caller,intent);
  if(this.#stopped||this.#connections.get(connectionId)!==entry)throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
  const grant=entry.grant;
  return {...this.#delegationResult(grant,{connectionId,exchangeId:grant.exchangeId,expiresAt:grant.expiresAt}),paperOrderAccepted:true,order:result.order};
 }
 async paperQuote(session,{exchangeId,market}){
  requireAcceptedExchangeEgress();
  await this.#caller(session);
  if(!cex.has(exchangeId)||exchangeId==='robinhood')throw Error('PUBLIC_MARKET_PROVIDER_REQUIRED');
  // Explicit per-install CLI selection; a failed CLI never silently switches sources.
  const useCli=this.#officialMarkets&&['binance','bitget','okx'].includes(exchangeId);
  const quote=useCli?await this.#officialMarkets.ticker(session,exchangeId,market):await this.#publicMarkets.ticker(exchangeId,market);
  await this.#caller(session);return {...quote,mode:'paper',exchangeConnected:false};
 }
 async enroll(session){const caller=await this.#caller(session);return this.#enrollment.initialize(caller);}
 async #krakenPaperStatus(session,selection,entry){
  const balance=await this.#krakenPaper.balance(session),history=await this.#krakenPaper.history(session),cash=balance.balances?.USD?.available;
  if(typeof cash!=='string'||!/^\d{1,12}(?:\.\d{1,18})?$/.test(cash)||!Number.isSafeInteger(history.filled_count)||history.filled_count<0)throw Error('INVALID_KRAKEN_CLI_RESPONSE');
  const [whole,fraction='']=cash.split('.'),cents=BigInt(whole)*100n+BigInt(fraction.padEnd(2,'0').slice(0,2));
  return {mode:'paper',engine:'kraken-cli',pricing:'kraken-public-prices-required',paperSessionId:entry.id,deviceAuthenticated:true,exchangeId:selection.exchangeId,network:selection.network,exchangeConnected:false,virtualCashCents:cents.toString(),trades:history.filled_count};
 }
 async paperSession(session,{exchangeId,network}){
  const caller=await this.#caller(session);const approved=this.#store.approvedSession(caller,exchangeId,network);if([2,3].includes(approved?.version)&&approved.mode==='paper')return this.reconnect(session,{exchangeId,network,mode:'paper'});
  const profile=catalog.providers.find(item=>item.id===exchangeId);if(!profile?.networks.includes(network))throw new Error('UNSUPPORTED_EXCHANGE_NETWORK');
  const key=JSON.stringify([caller.accountId,caller.ownerDeviceId,caller.agentId,exchangeId,network]);
  if(exchangeId==='kraken'&&this.#krakenPaper){
   requireAcceptedExchangeEgress();
   await this.#krakenPaper.open(session);if(!this.#paper.has(key))this.#paper.set(key,{id:randomUUID()});
   return this.#krakenPaperStatus(session,{exchangeId,network},this.#paper.get(key));
  }
  if(!this.#paper.has(key))this.#paper.set(key,{id:randomUUID(),account:new PaperAccount()});const entry=this.#paper.get(key);
  return {mode:'paper',engine:'local-manual',paperSessionId:entry.id,deviceAuthenticated:true,exchangeId,network,exchangeConnected:false,virtualCashCents:entry.account.cash.toString(),trades:entry.account.orders.length};
 }
 async paperOrder(session,selection,intent){
  const owner=await this.#caller(session),approved=this.#store.approvedSession(owner,selection.exchangeId,selection.network);
  if([2,3].includes(approved?.version)&&approved.mode==='paper'){
   if(!intent||Object.keys(intent).some(key=>!['symbol','side','quantity','price'].includes(key)))throw Error('INVALID_PAPER_ORDER');
   const connection=await this.reconnect(session,{...selection,mode:'paper'}),symbol=intent.symbol?.trim().toUpperCase();
   return this.delegatedPaperOrder(session,connection.connectionId,{id:randomUUID(),market:symbol?.includes('/')?symbol:symbol+'/USD',side:intent.side,amount:intent.quantity,price:intent.price});
  }
  const sessionStatus=await this.paperSession(session,selection),caller=await this.#caller(session);
  const entry=this.#paper.get(JSON.stringify([caller.accountId,caller.ownerDeviceId,caller.agentId,selection.exchangeId,selection.network]));if(!entry)throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
  if(selection.exchangeId==='kraken'&&this.#krakenPaper){
   if(!intent||typeof intent!=='object'||Array.isArray(intent)||Object.keys(intent).some(key=>!['symbol','side','quantity','price'].includes(key))||typeof intent.symbol!=='string')throw Error('INVALID_PAPER_ORDER');
   const symbol=intent.symbol.trim().toUpperCase(),market=symbol.includes('/')?symbol:symbol+'/USD';
   await this.#krakenPaper.order(session,{market,side:intent.side,quantity:intent.quantity,type:'limit',price:intent.price});
   return {...await this.#krakenPaperStatus(session,selection,entry),paperOrderAccepted:true};
  }
  entry.account.order(intent);return {...sessionStatus,virtualCashCents:entry.account.cash.toString(),trades:entry.account.orders.length};
 }
 async registerBinding(session,options){
  requireAcceptedExchangeEgress();
  const {exchangeId,network,configuration}=snapshotProtectedBindingInput(options);
  const caller=await this.#caller(session);
  const ticket=this.#accountLifecycle.observe(caller);
  const isCex=cex.has(exchangeId),ports=captureTradingBindingEnrollment(this.#host,isCex);
  const requireCurrent=()=>{
   if(this.#stopped||!this.#accountLifecycle.current(ticket))throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
   ports.current();
  };
  const operation=new I_MortalBoundedOperation();
  const wait=async call=>{
   requireCurrent();
   const {value}=await operation.wait(call).catch(()=>{throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');});
   requireCurrent();
   return value;
  };
  const verify=async()=>{
   if(await wait(()=>ports.verify(structuredClone(caller),{exchangeId,network,configuration:structuredClone(configuration)}))!==true)
    throw Error('TEE_PROTECTED_EXECUTION_REQUIRED');
  };
  const reauthenticate=async()=>{
   const current=await wait(()=>this.#caller(session));
   if(['accountId','agentId','ownerDeviceId','sessionId'].some(k=>current[k]!==caller[k]))
    throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
  };
  try{
   await verify();
   const permissionEvidence=isCex?await wait(()=>verifyProtectedEnrollmentPermissions({
    gateway:ports.permissions,caller,exchangeId,network,configuration,clock:this.#clock})):null;
   if(await wait(()=>ports.confirm({...caller,exchangeId,network,configuration:structuredClone(configuration)}))!==true)
    throw Error('OWNER_DEVICE_CONFIRMATION_REQUIRED');
   await verify();
   await reauthenticate();
   if(permissionEvidence){
    const command=prepareCexBinding({requestId:randomUUID(),accountId:caller.accountId,
     agentId:caller.agentId,ownerDeviceId:caller.ownerDeviceId,sessionId:caller.sessionId,
     exchangeId,network,executionRef:configuration.executionRef,
     permissionCommandDigest:permissionEvidence.commandDigest,
     permissionCheckedAt:permissionEvidence.checkedAt,
     permissionExpiresAt:permissionEvidence.expiresAt});
    requireCurrentEnrollmentPermissions(permissionEvidence,this.#clock());
    const response=snapshotAgentEnvelope({message:await wait(()=>ports.commit(command))}).message;
    await reauthenticate();
    const binding=projectCexBindingReceipt(command,response,this.#clock());
    requireCurrent();
    operation.assertCurrent();
    return binding;
   }
   return await wait(()=>this.#vault.register({accountId:caller.accountId,exchangeId,network,credentials:{},configuration}));
  }finally{operation.retire();}
 }
 async connect(session,grant,priorTicket){grant=I_MortalGrantSnapshot(grant);if(grant?.mode!=="paper")requireAcceptedExchangeEgress();if(!this.#developmentLocalExecution&&grant?.version!==3)throw Error('AGENT_SESSION_BIOMETRIC_REQUIRED');if(this.#stopped)throw new Error('TRADING_STOPPED');const caller=await this.#caller(session);if(priorTicket!==undefined&&!this.#accountLifecycle.current(priorTicket))throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');const ticket=this.#accountLifecycle.begin(caller);try{const connected=await this.#runtime.connect(grant,caller);let saved=false;if(!this.#stopped&&this.#accountLifecycle.current(ticket)){try{this.#store.saveApprovedSession(grant);saved=true;}catch{}}if(!saved||this.#stopped||!this.#accountLifecycle.current(ticket)){try{await new I_MortalCloseOnce().run({retire:[],disconnect:()=>[()=>this.#runtime.disconnect(connected.connectionId,caller)],finalize:()=>{}});}catch{}throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');}this.#connections.set(connected.connectionId,Object.freeze({caller,grant}));return [2,3].includes(grant.version)?this.#delegationResult(grant,connected):{...connected,mode:'live'};}catch(error){throw new Error(connectionErrorCode(error));}}
 async reconnect(session,{exchangeId,network,mode='live',tradeExpiry,market,marketRef}){
  if(mode!=='paper')requireAcceptedExchangeEgress();
  const caller=await this.#caller(session),ticket=this.#accountLifecycle.begin(caller),stored=this.#store.approvedSession(caller,exchangeId,network),grant=stored?I_MortalGrantSnapshot(stored):null;
  if(!grant||(grant.mode??'live')!==mode||(tradeExpiry!==undefined&&grant.tradeExpiry!==tradeExpiry)||(market!==undefined&&grant.market!==market)||(marketRef!==undefined&&grant.marketRef!==marketRef)||!await this.#authority.verifyGrant(grant,caller))throw Error('TRADING_AUTHORIZATION_REQUIRED');
  if(this.#stopped||!this.#accountLifecycle.current(ticket))throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
  for(const[id,entry]of this.#connections)if(entry.grant.id===grant.id&&entry.caller.accountId===caller.accountId&&entry.caller.agentId===caller.agentId){
   const checked=await this.#runtime.checkConnection(id,caller);
   if(this.#stopped||!this.#accountLifecycle.current(ticket)||this.#connections.get(id)!==entry)throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
   return {...([2,3].includes(grant.version)?this.#delegationResult(grant,checked):{...checked,mode:'live'}),resumed:true};
  }
  const connected=await this.connect(session,grant,ticket);
  if(this.#stopped||!this.#accountLifecycle.current(ticket))throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
  return {...connected,resumed:true};
 }
 async tradingAgentStatus(session){
  const {grant}=await this.#agentSessions.authenticate(session);
  if(grant.mode!=='paper')requireAcceptedExchangeEgress();
  return [...this.#connections].filter(([,entry])=>entry.grant.id===grant.id).map(([connectionId])=>({connectionId,exchangeId:grant.exchangeId,mode:grant.mode,expiresAt:grant.expiresAt,connected:false,tradingAuthorized:true,appLoginAllowed:false}));
 }
 async status(session){
  if(isTradingSession(session))return this.tradingAgentStatus(session);
  const caller=await this.#authenticatedCaller(session),ticket=this.#accountLifecycle.observe(caller);
  const entries=[...this.#connections].filter(([,entry])=>entry.caller.accountId===caller.accountId
   &&entry.caller.agentId===caller.agentId&&entry.caller.ownerDeviceId===caller.ownerDeviceId);
  // Saved grants remain visible as local metadata while exchange egress is unavailable.
  const rows=entries.map(([connectionId,entry])=>({connectionId,exchangeId:entry.grant.exchangeId,network:entry.grant.network,market:entry.grant.market,tradeExpiry:entry.grant.tradeExpiry??null,mode:entry.grant.mode??'live',expiresAt:entry.grant.expiresAt,connected:false}));
  for(const [connectionId,{entry}] of this.#pendingAgentStops){
   if(!this.#connections.has(connectionId)&&entry.caller.accountId===caller.accountId
      &&entry.caller.agentId===caller.agentId&&entry.caller.ownerDeviceId===caller.ownerDeviceId)
    rows.push({connectionId,exchangeId:entry.grant.exchangeId,network:entry.grant.network,
     market:entry.grant.market,tradeExpiry:entry.grant.tradeExpiry??null,mode:entry.grant.mode??'live',
     expiresAt:entry.grant.expiresAt,connected:false});
  }
  if(this.#stopped||!this.#accountLifecycle.current(ticket)||entries.some(([id,entry])=>this.#connections.get(id)!==entry))throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
  return rows;
 }
 #liveExecutionEntry(caller,connectionId,entry){
  assertTradingLiveEnabled(this.#host);if(this.#stopped)throw Error('TRADING_STOPPED');
  if(!entry||this.#connections.get(connectionId)!==entry||(entry.grant.mode??'live')!=='live'||entry.caller.accountId!==caller.accountId||entry.caller.agentId!==caller.agentId||entry.caller.ownerDeviceId!==caller.ownerDeviceId)throw Error('UNKNOWN_AGENT_CONNECTION');
 }
 async limitOrder(session,connectionId,intent){
  requireAcceptedExchangeEgress();
  assertTradingLiveEnabled(this.#host);if(this.#stopped)throw Error('TRADING_STOPPED');
  intent=I_MortalLimitIntent(intent);const entry=this.#connections.get(connectionId),caller=await this.#executionCaller(session,connectionId);
  this.#liveExecutionEntry(caller,connectionId,entry);
  const result=await this.#runtime.limitOrder(connectionId,caller,intent);
  try{this.#liveExecutionEntry(caller,connectionId,entry);}catch{throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');}
  return result;
 }
 async swap(session,connectionId,intent){
  requireAcceptedExchangeEgress();
  assertTradingLiveEnabled(this.#host);if(this.#stopped)throw Error('TRADING_STOPPED');
  intent=I_MortalSwapRequest(intent);const entry=this.#connections.get(connectionId),caller=await this.#executionCaller(session,connectionId);
  this.#liveExecutionEntry(caller,connectionId,entry);
  const result=await this.#runtime.swap(connectionId,caller,intent);
  try{this.#liveExecutionEntry(caller,connectionId,entry);}catch{throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');}
  return result;
 }
 async orderStatus(session,connectionId,orderId){
  requireAcceptedExchangeEgress();
  return this.#runtime.orderStatus(connectionId,await this.#executionCaller(session,connectionId),orderId);
 }
 async cancelOrder(session,connectionId,orderId){
  requireAcceptedExchangeEgress();
  return this.#runtime.cancelOrder(connectionId,await this.#executionCaller(session,connectionId),orderId);
 }
 async disconnect(session,connectionId){
  const caller=await this.#executionCaller(session,connectionId,this.#connections.get(connectionId)?.grant.mode??'live');
  const entry=this.#connections.get(connectionId);
  if(!entry||entry.caller.accountId!==caller.accountId||entry.caller.agentId!==caller.agentId)throw Error('UNKNOWN_AGENT_CONNECTION');
  await new I_MortalCloseOnce().run({
   retire:[()=>{this.#connections.delete(connectionId);}],
   disconnect:()=>[()=>this.#runtime.disconnect(connectionId,caller)],
   finalize:()=>{}
  });
  return {connectionId,connected:false};
 }
 async revoke(session,connectionId){
  const caller=await this.#caller(session),entry=this.#connections.get(connectionId);
  if(!entry||entry.caller.accountId!==caller.accountId||entry.caller.agentId!==caller.agentId)throw Error('UNKNOWN_AGENT_CONNECTION');
  await new I_MortalCloseOnce().run({
   retire:[()=>{this.#connections.delete(connectionId);},()=>this.#authority.revoke(entry.grant.id)],
   disconnect:()=>[()=>this.#runtime.disconnect(connectionId,entry.caller)],
   finalize:()=>{}
  });
  return {connectionId,connected:false};
 }
 async revokeBinding(session,ref){const caller=await this.#caller(session);this.#vault.revoke(caller.accountId,ref);}
 async stop(session){
  const caller=await this.#caller(session);
  const entries=[...this.#connections].filter(([,entry])=>entry.caller.accountId===caller.accountId&&entry.caller.agentId===caller.agentId);
  await this.#accountLifecycle.stop(caller,{
   retire:[()=>{for(const [id] of entries)this.#connections.delete(id);},...entries.map(([,entry])=>()=>this.#authority.revoke(entry.grant.id))],
   disconnect:()=>entries.map(([id,entry])=>()=>this.#runtime.disconnect(id,entry.caller)),
   finalize:()=>{}
  });
  return {stopped:true};
 }
 close(){
  return this.#closing.run({
   retire:[()=>{this.#stopped=true;},()=>this.#enrollment.retire(),()=>this.#agentSessions.retire()],
   disconnect:()=>[...this.#connections].map(([id,entry])=>()=>this.#runtime.disconnect(id,entry.caller)),
   finalize:()=>{this.#connections.clear();this.#pendingAgentStops.clear();this.#cexLinkSetups.clear();this.#paper.clear();this.#store.close();}
  });
 }
}
