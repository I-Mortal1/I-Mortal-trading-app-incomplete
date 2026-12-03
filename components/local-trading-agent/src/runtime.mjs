import {pinGateway} from './pinned-gateway.mjs';
import {requireAcceptedExchangeEgress} from './I_Mortal-provider-transport.mjs';
import {delegatedPaperAdapter} from './delegated-paper.mjs';
import {PaperAccount} from '../../account-authentication-host/wwwroot/paper-trading.mjs';
import {I_MortalCredentialMetadata} from './I_Mortal-credential-metadata.mjs';
import {PlatformTradeFeeGate} from './platform-trade-fee-gate.mjs';
import {AgentOrderMonitor} from './agent-order-monitor.mjs';
import {maximumTradeExpiry} from '../../account-authentication-host/wwwroot/trade-expiry.mjs';
import { randomUUID } from 'node:crypto';
import {digest} from './storage.mjs';
import {I_MortalCloseOnce} from './close-once.mjs';
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {I_MortalSerialQueue} from './serial-queue.mjs';
import {I_MortalGrantSnapshot} from './grant-snapshot.mjs';
import {I_MortalTradingCaller} from './trading-caller.mjs';
import {I_MortalLimitIntent,I_MortalSwapRequest} from './runtime-intent.mjs';
import {I_MortalExecutionPlan} from './execution-plan.mjs';
import {I_MortalOrderResult,I_MortalSwapResult,I_MortalOrderObservation,I_MortalCancelResult,I_MortalJournalRows,I_MortalOrderIdentity,I_MortalJournalPage} from './provider-result.mjs';


const scale = 10n ** 18n;
function units(value) {
  if (typeof value !== 'string' || !/^\d{1,24}(?:\.\d{1,18})?$/.test(value)) throw new Error('INVALID_DECIMAL_AMOUNT');
  const [whole, fraction = ''] = value.split('.');
  return BigInt(whole) * scale + BigInt(fraction.padEnd(18, '0'));
}

// Embedded by the native app, not exposed to browser or LLM scripts. authority,
// credentials, journal and signing implementations are trusted composition inputs.
// No 1Claw dependency. No owner/private key is accepted in an HTTP request.
export class LocalTradingAgent {
  #history; #fees; #authority; #credentials; #clock; #journal; #connections = new Map();
  #paperAccounts = new Map();
  #queue = new I_MortalSerialQueue();
  #lastTime = -1;
  constructor({ authority, credentials, journal, clock = Date.now, feeBackend, brokerBackend, transactionHistory }) {
    const metadata=pinGateway(credentials,['inspect'],'PROTECTED_CREDENTIAL_METADATA_REQUIRED');
    if (!authority?.verifyGrant || !authority?.verifyExchangePermissions || !journal?.reserve || !journal?.record)
      throw new Error('TRUSTED_LOCAL_SERVICES_REQUIRED');
    this.#authority = authority; this.#credentials = metadata; this.#journal = journal;
    this.#clock = clock;
    this.#history=transactionHistory;
    this.#fees = new PlatformTradeFeeGate({backend:feeBackend,brokerBackend,clock});
  }
  #now() {
    const now=this.#clock();
    if(!Number.isSafeInteger(now)||now<0||now<this.#lastTime)throw new Error('TRUSTED_CURRENT_TIME_REQUIRED');
    this.#lastTime=now;return now;
  }
  async #authorized(connectionId,caller,lifecycle=null,code='TEE_PROTECTED_EXECUTION_UNCERTAIN') {
    const check=async call=>lifecycle?(await this.#phase(lifecycle,call,code)).value===true:await call()===true;
    this.#credentials.current();
    const connection=this.#connection(connectionId,caller);
    if(!await check(()=>this.#authority.verifyGrant(connection.grant,caller)))throw new Error('TRADING_GRANT_REVOKED');
    if(!await check(()=>this.#authority.verifyExchangePermissions(connection.grant,connection.adapter)))throw new Error('TRADE_ONLY_PERMISSION_VERIFICATION_REQUIRED');
    if(this.#connection(connectionId,caller)!==connection||!await check(()=>this.#authority.verifyGrant(connection.grant,caller)))throw new Error('TRADING_GRANT_REVOKED');
    this.#connection(connectionId,caller);
    this.#credentials.current();
    return connection;
  }
  async connect(signedGrant, caller) {
    const grant = I_MortalGrantSnapshot(signedGrant);
    if (grant?.mode !== 'paper' || ![2, 3].includes(grant.version)) requireAcceptedExchangeEgress();
    caller=I_MortalTradingCaller(caller);
    const lifecycle=new I_MortalBoundedOperation(),code='TEE_PROTECTED_EXECUTION_UNCERTAIN';
    let adapter=null,publishedId=null;
    const cleanup=new I_MortalCloseOnce();
    const close=target=>cleanup.run({retire:[],disconnect:()=>[()=>target.close()],finalize:()=>{}});
    try{
    if ((await this.#phase(lifecycle,()=>this.#authority.verifyGrant(grant,caller),code)).value!==true) throw new Error('OWNER_DEVICE_AUTHORIZATION_REQUIRED');
    if (grant.accountId !== caller.accountId || grant.agentId !== caller.agentId || !grant.ownerDeviceId || grant.ownerDeviceId !== caller.ownerDeviceId ||
        !grant.exchangeId || !grant.network || !grant.market || !grant.credentialRef ||
        !Number.isSafeInteger(grant.expiresAt) || grant.expiresAt <= this.#now() ||
        grant.expiresAt > maximumTradeExpiry(this.#now()) || !grant.id ||
        !['limit-order','swap'].includes(grant.kind))
      throw new Error('INVALID_TRADING_GRANT');
    if (grant.kind === 'limit-order' && (units(grant.maxAmount) <= 0n || units(grant.maxNotional) <= 0n || units(grant.maxTotalNotional) < units(grant.maxNotional))) throw new Error('INVALID_TRADING_GRANT');
    if (grant.kind === 'swap' && (!/^[1-9]\d{0,77}$/.test(grant.maxInputUnits ?? '') || !/^[1-9]\d{0,77}$/.test(grant.maxTotalInputUnits ?? '') || BigInt(grant.maxTotalInputUnits) < BigInt(grant.maxInputUnits) || !Number.isInteger(grant.maxSlippageBps) || grant.maxSlippageBps < 0 || grant.maxSlippageBps > 100)) throw new Error('INVALID_TRADING_GRANT');
    if (this.#connections.size >= 100) throw new Error('CONNECTION_LIMIT_REACHED');
    await this.#voidPhase(lifecycle,()=>this.#fees.check(grant,caller),code);
    const credential = I_MortalCredentialMetadata((await this.#phase(lifecycle,()=>this.#credentials.invoke('inspect',grant.accountId,grant.credentialRef,grant.exchangeId),code)).value,{accountId:grant.accountId,credentialRef:grant.credentialRef,exchangeId:grant.exchangeId,network:grant.network,ownerDeviceId:grant.ownerDeviceId,bindingHash:grant.bindingHash});
    adapter=(await this.#phase(lifecycle,async()=>{
      const accountKey = this.#paperAccountKey(grant);
      let paper = this.#paperAccounts.get(accountKey);
      if (!paper) {
        paper = {account: new PaperAccount(), orders: new Map()};
        this.#paperAccounts.set(accountKey, paper);
      }
      const candidate=delegatedPaperAdapter(grant,paper.account,paper.orders);
      try{lifecycle.assertCurrent();}catch{try{await close(candidate);}catch{}throw Error(code);}
      return candidate;
    },code)).value;
    lifecycle.assertCurrent();
      if(grant.mode==='paper'&&adapter.mode!=='paper')throw Error('TRADING_MODE_MISMATCH');
      await this.#phase(lifecycle,()=>adapter.probe(),code);
      // Authenticated balances alone do not establish trade-only permissions.
      if ((await this.#phase(lifecycle,()=>this.#authority.verifyExchangePermissions(grant,adapter),code)).value!==true) throw new Error('TRADE_ONLY_PERMISSION_VERIFICATION_REQUIRED');
      if((await this.#phase(lifecycle,()=>this.#authority.verifyGrant(grant,caller),code)).value!==true)throw new Error('TRADING_GRANT_REVOKED');
      if(grant.expiresAt<=this.#now())throw new Error('TRADING_GRANT_EXPIRED');
      if(this.#connections.size>=100)throw new Error('CONNECTION_LIMIT_REACHED');
      const id = randomUUID();
      const connection={grant,adapter,monitor:null,monitorCursor:0,monitorAfter:'',monitorScanning:false,observedTerminal:new Set()};
      lifecycle.assertCurrent();
      this.#credentials.current();
      this.#connections.set(id,connection);publishedId=id;
      if(grant.mode==='live'&&grant.kind==='limit-order'){
        const pinnedCaller=caller;
        connection.monitor=new AgentOrderMonitor({scan:()=>this.reconcileTrackedOrders(id,pinnedCaller)});
        connection.monitor.start();
      }
      return { connectionId: id, exchangeId: grant.exchangeId, expiresAt: grant.expiresAt, connected: true };
    } catch (error) {
      if(publishedId){const connection=this.#connections.get(publishedId);this.#connections.delete(publishedId);try{connection?.monitor?.close();}catch{}}
      if(adapter)try{await close(adapter);}catch{}
      throw error;
    }finally{lifecycle.retire();}
  }
  #paperAccountKey(grant) {
    return JSON.stringify([grant.accountId, grant.agentId, grant.ownerDeviceId,
      grant.exchangeId, grant.network, grant.id]);
  }
  paperAccountSummary(grant) {
    const account = this.#paperAccounts.get(this.#paperAccountKey(grant))?.account;
    return {virtualCashCents: account?.cash.toString() ?? '1000000', trades: account?.orders.length ?? 0};
  }
  #connection(id, caller) {
    const connection = this.#connections.get(id);
    if (!connection || connection.grant.accountId !== caller.accountId || connection.grant.agentId !== caller.agentId || connection.grant.ownerDeviceId !== caller.ownerDeviceId)
      throw new Error('UNKNOWN_AGENT_CONNECTION');
    if (connection.grant.expiresAt <= this.#now()) throw new Error('TRADING_GRANT_EXPIRED');
    return connection;
  }
  async #phase(lifecycle,call,code){
    try{return await lifecycle.wait(call);}catch{throw Error(code);}
  }
  async #voidPhase(lifecycle,call,code){
    try{await lifecycle.waitVoid(call);}catch{throw Error(code);}
  }
  async #recordUncertain(grant,intent,reference,activity){
    try{await new I_MortalCloseOnce().run({
      retire:[],
      disconnect:()=>[()=>this.#journal.record(grant.id,intent.id,'uncertain',reference),...(activity?[async()=>{
        const row={...activity,status:'uncertain',reference};
        try{row.updatedAt=this.#now();}catch{/* Retain the last validated timestamp. */}
        await this.#history.record(grant.accountId,row);
      }]:[])],
      finalize:()=>{}
    });}catch{/* Independent durable reconciliation is still required. */}
  }
  async limitOrder(connectionId, caller, request) {
    caller=I_MortalTradingCaller(caller);
    const intent=I_MortalLimitIntent(request);
    // Serialize budget reservation and submission. The durable journal must also
    // enforce grant-wide totals and idempotency across restart/process boundaries.
    const operation = this.#queue.run('ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED',async () => {
      const lifecycle=new I_MortalBoundedOperation();
      try{
      const connection = this.#connection(connectionId, caller), grant = connection.grant;
      if (grant.kind !== 'limit-order') throw new Error('ORDER_GRANT_REQUIRED');
      const dexOrder=['uniswap','pancakeswap','aerodrome','curve','jupiter','raydium','hyperliquid'].includes(grant.exchangeId)&&grant.mode!=='paper';
      if(dexOrder&&typeof this.#history?.record!=='function')throw Error('DURABLE_TRANSACTION_HISTORY_REQUIRED');
      if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(intent.id ?? '') ||
          intent.market !== grant.market || !['buy','sell'].includes(intent.side)) throw new Error('UNAUTHORIZED_ORDER');
      const amount = units(intent.amount), price = units(intent.price);
      const notional = (amount * price + scale - 1n) / scale;
      if (amount <= 0n || price <= 0n || amount > units(grant.maxAmount) || notional > units(grant.maxNotional))
        throw new Error('TRADING_LIMIT_EXCEEDED');
      await this.#authorized(connectionId,caller,lifecycle,'ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
      if(grant.mode==='paper'){
        try{connection.adapter.checkLimit(intent);}catch{throw Error('UNAUTHORIZED_ORDER');}
      }
      // Reserve before signing. An ambiguous response must remain reserved and
      // never be retried automatically; reconciliation is an independent operation.
      await this.#voidPhase(lifecycle,()=>this.#journal.reserve({accountId:grant.accountId,grantId:grant.id,intentId:intent.id,notional:notional.toString(),maximum:units(grant.maxTotalNotional).toString()}),'ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
      const feeLease = (await this.#phase(lifecycle,()=>this.#fees.reserve(grant,caller,intent),'ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED')).value;
      const orderActivity=dexOrder?{id:'agent:'+digest([grant.id,intent.id]),type:intent.side==='sell'?'sell':'buy',status:'pending',network:grant.network,asset:grant.market,amount:intent.amount,amountFormat:'display',direction:'exchange',reference:null,createdAt:this.#now(),updatedAt:this.#now(),origin:'agent',venue:grant.exchangeId,mode:'live',fees:[{kind:'network',status:'unavailable',amount:null,asset:'native',network:grant.network},...(grant.exchangeId==='hyperliquid'?[{kind:'builder',status:'unavailable',amount:null,asset:'provider fee asset',network:grant.network}]:[{kind:'platform',status:'reserved',amount:'0.05',asset:'USDC',network:'base'}])]}:null;
      let knownReference=null;
      let order;
      try {
        if(orderActivity)await this.#voidPhase(lifecycle,()=>this.#history.record(grant.accountId,orderActivity),'ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
        await this.#authorized(connectionId,caller,lifecycle,'ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
        await this.#voidPhase(lifecycle,()=>this.#fees.assertReserved(feeLease,grant,caller),'ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
        await this.#authorized(connectionId,caller,lifecycle,'ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
        lifecycle.assertCurrent();
        order = I_MortalOrderResult(await connection.adapter.placeLimit(intent));knownReference=order.id;
        await this.#voidPhase(lifecycle,()=>this.#journal.record(grant.id,intent.id,'submitted',knownReference),'ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
        if(orderActivity){orderActivity.status='submitted';orderActivity.reference=knownReference;orderActivity.updatedAt=this.#now();await this.#voidPhase(lifecycle,()=>this.#history.record(grant.accountId,orderActivity),'ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');}
        await this.#voidPhase(lifecycle,()=>this.#fees.submitted(feeLease,grant,caller,order.id),'ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
      } catch {
        await this.#recordUncertain(grant,intent,knownReference,orderActivity);
        throw new Error('ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
      }
      // Publication can fail after a durable submission. Preserve that outcome.
      try {
        await this.#authorized(connectionId,caller,lifecycle,'ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
        lifecycle.assertCurrent();
      } catch {
        throw new Error('ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
      }
      return { status: 'submitted', order };
      }finally{lifecycle.retire();}
    });

    return operation;
  }
  async swap(connectionId, caller, request) {
    caller=I_MortalTradingCaller(caller);
    request=I_MortalSwapRequest(request);
    const intent=Object.freeze({id:request.id,amountIn:request.amountIn,slippageBps:request.slippageBps,deadline:request.deadline});
    const operation = this.#queue.run('SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED',async () => {
      const lifecycle=new I_MortalBoundedOperation();
      try{
      const connection = this.#connection(connectionId, caller), grant = connection.grant;
      if (grant.kind !== 'swap') throw new Error('SWAP_GRANT_REQUIRED');
      if(grant.mode!=='paper'&&typeof this.#history?.record!=='function')throw Error('DURABLE_TRANSACTION_HISTORY_REQUIRED');
      if (typeof connection.adapter.buildSwap !== 'function' || typeof connection.adapter.submit !== 'function') throw new Error('SWAP_ADAPTER_REQUIRED');
      if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(intent.id ?? '') ||
          typeof intent.amountIn !== 'string' || !/^[1-9]\d{0,77}$/.test(intent.amountIn) ||
          typeof grant.maxInputUnits !== 'string' || !/^[1-9]\d{0,77}$/.test(grant.maxInputUnits) ||
          typeof grant.maxTotalInputUnits !== 'string' || !/^[1-9]\d{0,77}$/.test(grant.maxTotalInputUnits) ||
          BigInt(intent.amountIn) > BigInt(grant.maxInputUnits) ||
          !Number.isInteger(intent.slippageBps) || intent.slippageBps < 0 ||
          !Number.isInteger(grant.maxSlippageBps) || grant.maxSlippageBps > 100 || intent.slippageBps > grant.maxSlippageBps)
        throw new Error('SWAP_LIMIT_EXCEEDED');
      if ((await this.#phase(lifecycle,()=>this.#authority.verifyGrant(grant,caller),'SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED')).value!==true) throw new Error('TRADING_GRANT_REVOKED');
      if((await this.#phase(lifecycle,()=>this.#authority.verifyExchangePermissions(grant,connection.adapter),'SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED')).value!==true)throw new Error('TRADE_ONLY_PERMISSION_VERIFICATION_REQUIRED');
      let plan = I_MortalExecutionPlan((await this.#phase(lifecycle,()=>connection.adapter.buildSwap(intent),'SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED')).value);
      if (plan.exchangeId && plan.exchangeId !== grant.exchangeId) throw new Error('SWAP_EXCHANGE_MISMATCH');
      await this.#authorized(connectionId,caller,lifecycle,'SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
      // EVM account simulation/finite approvals precede durable budget and fee
      // reservation. The fee/gas scopes then bind the prepared execution bundle.
      if(typeof connection.adapter.prepareSubmission==='function'){
        plan=I_MortalExecutionPlan((await this.#phase(lifecycle,()=>connection.adapter.prepareSubmission(plan,Object.freeze({grant,intent})),'SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED')).value);
        await this.#authorized(connectionId,caller,lifecycle,'SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
      }
      const venuePlan=plan.plan??plan.intent??plan;
      if(plan.exchangeId&&plan.exchangeId!==grant.exchangeId||venuePlan.exchangeId&&venuePlan.exchangeId!==grant.exchangeId)throw Error('SWAP_EXCHANGE_MISMATCH');
      // Driver validates the signed grant’s exact wallet/chain/tokens against the
      // constructed plan; native signing rechecks the grant at execution time.
      await this.#voidPhase(lifecycle,()=>this.#journal.reserve({accountId:grant.accountId,grantId:grant.id,intentId:intent.id,notional:intent.amountIn,maximum:grant.maxTotalInputUnits}),'SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
      const feeLease = (await this.#phase(lifecycle,()=>this.#fees.reserve(grant,caller,{...intent,executionPlanDigest:digest(plan)}),'SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED')).value;
      const raw=plan.plan??plan.intent??plan;
      const activity={id:'agent:'+digest([grant.id,intent.id]),type:request.action==='sell'?'sell':'swap',status:'pending',network:grant.network,asset:raw.tokenIn??grant.tokenIn??grant.market,amount:intent.amountIn,amountFormat:'base-units',direction:'exchange',reference:null,createdAt:this.#now(),updatedAt:this.#now(),origin:'agent',venue:grant.exchangeId,mode:grant.mode??'live',fees:[{kind:'network',status:'unavailable',amount:null,asset:'native',network:grant.network},...(grant.exchangeId==='hyperliquid'?[{kind:'builder',status:'unavailable',amount:null,asset:'provider fee asset',network:grant.network}]:[{kind:'platform',status:grant.mode==='paper'?'waived':'reserved',amount:grant.mode==='paper'?'0':'0.05',asset:'USDC',network:'base'}])]};
      if(raw.tokenOut??grant.tokenOut)activity.counterAsset=raw.tokenOut??grant.tokenOut;
      if(grant.wallet)activity.from=grant.wallet;
      let knownReference=null;
      try {
        if(grant.mode!=='paper')await this.#voidPhase(lifecycle,()=>this.#history.record(grant.accountId,activity),'SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
        await this.#authorized(connectionId,caller,lifecycle,'SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
        await this.#voidPhase(lifecycle,()=>this.#fees.assertReserved(feeLease,grant,caller),'SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
        await this.#authorized(connectionId,caller,lifecycle,'SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
        lifecycle.assertCurrent();
        const result = I_MortalSwapResult(await connection.adapter.submit(plan, Object.freeze({ grant, intent })));knownReference=result.hash??result.signature;
        await this.#voidPhase(lifecycle,()=>this.#journal.record(grant.id,intent.id,'submitted',knownReference),'SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
        activity.status='submitted';activity.reference=knownReference;activity.updatedAt=this.#now();
        if(grant.mode!=='paper')await this.#voidPhase(lifecycle,()=>this.#history.record(grant.accountId,activity),'SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
        await this.#voidPhase(lifecycle,()=>this.#fees.submitted(feeLease,grant,caller,result.hash ?? result.signature),'SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
        return {status:'submitted',result};
      } catch {
        await this.#recordUncertain(grant,intent,knownReference,grant.mode!=='paper'?activity:null);
        throw new Error('SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
      }
      }finally{lifecycle.retire();}
    });

    return operation;
  }
  async checkFeeAuthorization(connectionId,caller){
    caller=I_MortalTradingCaller(caller);const lifecycle=new I_MortalBoundedOperation(),code='TEE_PROTECTED_EXECUTION_UNCERTAIN';
    try{const {grant}=await this.#authorized(connectionId,caller,lifecycle,code);await this.#voidPhase(lifecycle,()=>this.#fees.check(grant,caller),code);await this.#authorized(connectionId,caller,lifecycle,code);}finally{lifecycle.retire();}
  }
  async checkConnection(connectionId,caller){
    caller=I_MortalTradingCaller(caller);const lifecycle=new I_MortalBoundedOperation(),code='TEE_PROTECTED_EXECUTION_UNCERTAIN';
    try{const {grant,adapter}=await this.#authorized(connectionId,caller,lifecycle,code);await this.#phase(lifecycle,()=>adapter.probe(),code);await this.#authorized(connectionId,caller,lifecycle,code);return {connectionId,exchangeId:grant.exchangeId,expiresAt:grant.expiresAt,connected:true};}finally{lifecycle.retire();}
  }
  async #observeHint(grant,caller,order){
    const hint=new I_MortalBoundedOperation();
    try{await this.#voidPhase(hint,()=>this.#fees.observe(grant,caller,{id:order.id,symbol:order.symbol,status:order.status,filled:order.filled??null,remaining:order.remaining??null}),'ORDER_RECONCILIATION_MISMATCH');return 'observed';}
    catch{return 'deferred';}finally{hint.retire();}
  }
  async orderStatus(connectionId,caller,orderId){
    caller=I_MortalTradingCaller(caller);orderId=I_MortalOrderIdentity(orderId);const lifecycle=new I_MortalBoundedOperation();
    try{return await this.#orderStatus(connectionId,caller,orderId,lifecycle,'ORDER_RECONCILIATION_MISMATCH');}finally{lifecycle.retire();}
  }
  async #orderStatus(connectionId,caller,orderId,lifecycle,code){
    const {grant,adapter}=await this.#authorized(connectionId,caller,lifecycle,code);
    if(typeof this.#journal.hasOrder==='function'){
      if((await this.#phase(lifecycle,()=>this.#journal.hasOrder(grant.accountId,grant.id,orderId),code)).value!==true)throw Error('UNKNOWN_ORDER');
    }else{
      if(typeof this.#journal.intents!=='function')throw Error('UNKNOWN_ORDER');
      const rows=I_MortalJournalRows((await this.#phase(lifecycle,()=>this.#journal.intents(grant.accountId,grant.id),code)).value);
      if(typeof orderId!=='string'||!rows.some(intent=>intent.providerId===orderId))throw Error('UNKNOWN_ORDER');
    }
    if(typeof adapter.order!=='function')throw new Error('ORDER_QUERY_NOT_SUPPORTED');
    // Journal membership lookup may yield while a grant or connection is revoked.
    // Reauthorize before issuing the provider read, not only after its response.
    await this.#authorized(connectionId,caller,lifecycle,code);
    const order=I_MortalOrderObservation((await this.#phase(lifecycle,()=>adapter.order(orderId,grant.market),code)).value);
    await this.#authorized(connectionId,caller,lifecycle,code);
    if(order.id!==orderId||order.symbol!==grant.market)throw new Error('ORDER_RECONCILIATION_MISMATCH');
    if(this.#journal.reconcile)await this.#phase(lifecycle,()=>this.#journal.reconcile(grant.accountId,grant.id,orderId,order.status),code);
    await this.#authorized(connectionId,caller,lifecycle,code);
    // Observation is a bounded hint, never fill proof or cancellation authority.
    const feeReconciliation=await this.#observeHint(grant,caller,order);
    await this.#authorized(connectionId,caller,lifecycle,code);
    return {id:order.id,symbol:order.symbol,status:order.status,filled:order.filled,remaining:order.remaining,feeReconciliation};
  }
  async reconcileTrackedOrders(connectionId,caller){
    caller=I_MortalTradingCaller(caller);const lifecycle=new I_MortalBoundedOperation(),code='ORDER_RECONCILIATION_MISMATCH';
    let admitted=null;
    try{
      const connection=this.#connection(connectionId,caller);
      if(connection.monitorScanning)throw Error(code);
      connection.monitorScanning=true;admitted=connection;
      await this.#authorized(connectionId,caller,lifecycle,code);
      const {grant,adapter}=connection;
      const paged=typeof this.#journal.intentPage==='function';
      if(grant.kind!=='limit-order'||typeof adapter.order!=='function'||!paged&&typeof this.#journal.intents!=='function')return {checked:0};
      let orders,start=0,page=null,pageAfter=null;
      if(paged){
        pageAfter=connection.monitorAfter;
        page=I_MortalJournalPage((await this.#phase(lifecycle,()=>this.#journal.intentPage(grant.accountId,grant.id,pageAfter),code)).value,pageAfter);
        orders=[...new Set(page.rows.map(row=>row.providerId))];
      }else{
        const rows=I_MortalJournalRows((await this.#phase(lifecycle,()=>this.#journal.intents(grant.accountId,grant.id),code)).value);
        orders=[...new Set(rows.filter(row=>['submitted','uncertain'].includes(row.status)&&typeof row.providerId==='string'&&row.providerId.length<=160).map(row=>row.providerId))];
        start=connection.monitorCursor%Math.max(1,orders.length);
      }
      let checked=0;
      for(let offset=0;offset<Math.min(5,orders.length);offset++){
        const orderId=orders[(start+offset)%orders.length];if(connection.observedTerminal.has(orderId))continue;
        await this.#authorized(connectionId,caller,lifecycle,code);
        const result=await this.#orderStatus(connectionId,caller,orderId,lifecycle,code);checked++;
        await this.#authorized(connectionId,caller,lifecycle,code);
        if(['closed','canceled','expired','rejected'].includes(result.status)&&result.feeReconciliation==='observed'&&connection.observedTerminal.size<10000)connection.observedTerminal.add(orderId);
      }
      await this.#authorized(connectionId,caller,lifecycle,code);
      try{lifecycle.assertCurrent();}catch{throw Error(code);}
      if(paged){if(connection.monitorAfter===pageAfter)connection.monitorAfter=page.nextCursor;}else connection.monitorCursor=start+Math.min(5,orders.length);return {checked};
    }finally{if(admitted)admitted.monitorScanning=false;lifecycle.retire();}
  }
  async cancelOrder(connectionId,caller,orderId){
    caller=I_MortalTradingCaller(caller);orderId=I_MortalOrderIdentity(orderId);
    const operation=this.#queue.run('CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED',async()=>{
      const lifecycle=new I_MortalBoundedOperation(),code='CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED';
      try{
        const observed=await this.#orderStatus(connectionId,caller,orderId,lifecycle,code);
        if(observed.status!=='open')throw Error('ORDER_CANCEL_NOT_SUPPORTED');
        const {grant,adapter}=await this.#authorized(connectionId,caller,lifecycle,code);
        if(typeof adapter.cancel!=='function')throw new Error('ORDER_CANCEL_NOT_SUPPORTED');
        let reserved=false,acknowledged=false;
        try{
          if(grant.mode!=='paper'){
            if(typeof this.#journal.reserveCancellation!=='function'||typeof this.#journal.recordCancellation!=='function')throw Error(code);
            await this.#voidPhase(lifecycle,()=>this.#journal.reserveCancellation(grant.accountId,grant.id,orderId),code);reserved=true;
            await this.#authorized(connectionId,caller,lifecycle,code);
          }
          lifecycle.assertCurrent();
          // Keep an actual dispatched cancellation serialized until it settles.
          const result=I_MortalCancelResult(await adapter.cancel(orderId,grant.market),orderId);acknowledged=true;
          if(reserved)await this.#voidPhase(lifecycle,()=>this.#journal.recordCancellation(grant.accountId,grant.id,orderId,'acknowledged'),code);
          await this.#authorized(connectionId,caller,lifecycle,code);return result;
        }catch{
          if(reserved)try{await new I_MortalCloseOnce().run({retire:[],disconnect:()=>[()=>this.#journal.recordCancellation(grant.accountId,grant.id,orderId,acknowledged?'acknowledged':'uncertain')],finalize:()=>{}});}catch{}
          throw Error(code);
        }
      }finally{lifecycle.retire();}
    });
    return operation;
  }
  async disconnect(connectionId, caller) {
    caller=I_MortalTradingCaller(caller);
    const connection=this.#connections.get(connectionId);if(!connection||connection.grant.accountId!==caller.accountId||connection.grant.agentId!==caller.agentId||connection.grant.ownerDeviceId!==caller.ownerDeviceId)throw new Error('UNKNOWN_AGENT_CONNECTION');
    await new I_MortalCloseOnce().run({
      retire:[()=>{this.#connections.delete(connectionId);},()=>connection.monitor?.close()],
      disconnect:()=>[()=>connection.adapter.close()],
      finalize:()=>{}
    });
    return { connected: false };
  }
}
