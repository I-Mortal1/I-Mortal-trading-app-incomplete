// I_Mortal inert runtime tests. No real orders, signing, custody or providers.
import {mock,test} from 'node:test';
import assert from 'node:assert/strict';
let feeState;
mock.module('../src/platform-trade-fee-gate.mjs',{namedExports:{PlatformTradeFeeGate:class{
 constructor(){this.state=feeState;}async check(){await this.state.feeCheckPause?.();}async reserve(){await this.state.feeReservePause?.();return null;}
 async assertReserved(){await this.state.feeAssertPause?.();return this.state.feeAssertValue;}
 async submitted(){await this.state.feeSubmittedPause?.();}async observe(){this.state.feeObservations=(this.state.feeObservations??0)+1;await this.state.feeObservePause?.();}
}}});
mock.module('../src/storage.mjs',{namedExports:{digest:()=> 'public-fixture-digest'}});
const {LocalTradingAgent}=await import('../src/runtime.mjs');
const who=()=>({accountId:'public-account',agentId:'public-agent',ownerDeviceId:'public-device'});
const intent=()=>({id:'11111111-1111-4111-8111-111111111111',market:'A/B',side:'buy',amount:'1',price:'1'});
function deferred(){let resolve;const promise=new Promise(yes=>{resolve=yes;});return {promise,resolve};}
function fixture(kind='limit-order',mode='paper',paging=false,cancellation=false){
 const state={placed:0,submitted:0,canceled:0,closed:0,callers:[]};feeState=state;
 const grant={...who(),id:'public-grant',exchangeId:'uniswap',network:'Base',market:'A/B',credentialRef:'public-ref',expiresAt:61000,kind,mode,maxAmount:'2',maxNotional:'2',maxTotalNotional:'4',maxInputUnits:'2',maxTotalInputUnits:'4',maxSlippageBps:50};
 const runtime=new LocalTradingAgent({clock:()=>state.time??1000,transactionHistory:{record:(account,row)=>{(state.history??=[]).push(structuredClone(row));return state.historyHook?state.historyHook(row):Promise.resolve();}},authority:{verifyGrant:async(g,c)=>{state.callers.push(c);await state.pause?.();return state.grantResult??true;},verifyExchangePermissions:async()=>{await state.permissionPause?.();return state.permissionResult??true;}},credentials:{resolve:async()=>{state.resolved=(state.resolved??0)+1;await state.credentialPause?.();return {};}},journal:{...(cancellation?{recordCancellation:async(...args)=>{(state.cancelObservations??=[]).push(args);await state.cancelRecordHook?.(...args);},reserveCancellation:async(...args)=>{state.cancelReservations=(state.cancelReservations??0)+1;state.cancelReservationArgs=args;await state.cancelReservePause?.();return state.cancelReserveValue;}}:{}),...(paging?{intentPage:(...args)=>state.pageHook(...args),hasOrder:()=>state.hasOrderResult??true}:{}),reserve:async()=>{await state.reservePause?.();return state.reserveValue;},record:async(grantId,intentId,status,reference)=>{(state.records??=[]).push({status,reference});await state.recordHook?.({status,reference});await state.recordPause?.();},reconcile:async(account,grantId,orderId,status)=>{state.reconciledStatus=status;await state.reconcilePause?.();},intents:()=>state.intentsHook?state.intentsHook():[{providerId:'public-order',status:'submitted'}]},factory:async()=>{state.factories=(state.factories??0)+1;await state.factoryPause?.();return ({mode,probe:async()=>{await state.probePause?.();},close:async()=>{state.closed++;},placeLimit:async value=>{state.placed++;state.orderIntent=value;await state.afterPlace?.();return state.orderResult??{id:'public-order'};},order:async()=>{state.orderQueries=(state.orderQueries??0)+1;await state.orderPause?.();return state.observation??({id:'public-order',symbol:'A/B',status:'open',filled:0,remaining:1});},cancel:async orderId=>{state.canceled++;await state.cancelHook?.();await state.cancelPause?.();return state.cancelResult??{id:orderId};},buildSwap:async value=>{state.swapIntent=value;await state.buildPause?.();return state.buildPlan??{tokenIn:'A',tokenOut:'B'};},...(state.prepare?{prepareSubmission:state.prepare}:{}),submit:async value=>{state.submitted++;state.submittedPlan=value;await state.afterSubmit?.();return state.swapResult??{hash:'public-hash'};}});}});
 return {runtime,grant,state};
}
test('connect detaches caller before its first authorization await',async()=>{
 const f=fixture(),caller=who(),entered=deferred(),gate=deferred();f.state.pause=async()=>{entered.resolve();await gate.promise;};
 const pending=f.runtime.connect(f.grant,caller);await entered.promise;caller.accountId='changed';gate.resolve();await pending;
 assert(f.state.callers.every(c=>c.accountId==='public-account'&&Object.isFrozen(c)));
});
test('queued limit order retains the caller captured at invocation',async()=>{
 const f=fixture(),caller=who(),connection=await f.runtime.connect(f.grant,caller);
 const pending=f.runtime.limitOrder(connection.connectionId,caller,intent());caller.accountId='changed';await pending;assert.equal(f.state.placed,1);
});
test('wrong account cannot become authorized by mutation while order is queued',async()=>{
 const f=fixture(),connection=await f.runtime.connect(f.grant,who()),caller={...who(),accountId:'other'};
 const pending=f.runtime.limitOrder(connection.connectionId,caller,intent());caller.accountId='public-account';
 await assert.rejects(pending,/UNKNOWN_AGENT_CONNECTION/);assert.equal(f.state.placed,0);
});
test('queued swap preserves delegated public bindings and immutable identity',async()=>{
 const f=fixture('swap'),connection=await f.runtime.connect(f.grant,who()),caller={...who(),authentication:'trading-delegation',grantId:'public-grant',signerAddress:'public-address'};
 const pending=f.runtime.swap(connection.connectionId,caller,{id:intent().id,amountIn:'1',slippageBps:1,deadline:5000});caller.grantId='changed';caller.accountId='changed';await pending;
 const checked=f.state.callers.filter(c=>c.authentication==='trading-delegation');assert(checked.length>0);assert(checked.every(c=>Object.isFrozen(c)&&c.grantId==='public-grant'));assert.equal(f.state.submitted,1);
});
test('queued cancellation cannot acquire ownership through later mutation',async()=>{
 const f=fixture(),connection=await f.runtime.connect(f.grant,who()),caller={...who(),accountId:'other'};
 const pending=f.runtime.cancelOrder(connection.connectionId,caller,'public-order');caller.accountId='public-account';await assert.rejects(pending,/UNKNOWN_AGENT_CONNECTION/);assert.equal(f.state.canceled,0);
});
test('read and reconciliation methods retain immutable caller across awaits',async()=>{
 for(const method of ['checkConnection','checkFeeAuthorization','orderStatus','reconcileTrackedOrders']){
  const f=fixture(),caller=who(),connection=await f.runtime.connect(f.grant,caller),entered=deferred(),gate=deferred();f.state.pause=async()=>{entered.resolve();await gate.promise;};
  const pending=f.runtime[method](connection.connectionId,caller,'public-order');await entered.promise;caller.accountId='changed';gate.resolve();await pending;
  assert(f.state.callers.every(c=>c.accountId==='public-account'&&Object.isFrozen(c)),method);
 }
});
test('device mismatch cannot connect, query or disconnect an existing runtime connection',async()=>{
 const f=fixture(),wrong={...who(),ownerDeviceId:'other-device'};await assert.rejects(f.runtime.connect(f.grant,wrong),/INVALID_TRADING_GRANT/);
 const connection=await f.runtime.connect(f.grant,who());await assert.rejects(f.runtime.checkConnection(connection.connectionId,wrong),/UNKNOWN_AGENT_CONNECTION/);
 await assert.rejects(f.runtime.disconnect(connection.connectionId,wrong),/UNKNOWN_AGENT_CONNECTION/);assert.equal(f.state.closed,0);await f.runtime.disconnect(connection.connectionId,who());assert.equal(f.state.closed,1);
});
test('every runtime caller entry denies identity getters before invoking them',async()=>{
 const f=fixture();let reads=0;const caller={...who()};Object.defineProperty(caller,'accountId',{enumerable:true,get(){reads++;return 'public-account';}});
 const operations=[()=>f.runtime.connect(f.grant,caller),()=>f.runtime.limitOrder('missing',caller,intent()),()=>f.runtime.swap('missing',caller,{}),()=>f.runtime.checkConnection('missing',caller),()=>f.runtime.checkFeeAuthorization('missing',caller),()=>f.runtime.orderStatus('missing',caller,'public-order'),()=>f.runtime.reconcileTrackedOrders('missing',caller),()=>f.runtime.cancelOrder('missing',caller,'public-order'),()=>f.runtime.disconnect('missing',caller)];
 for(const call of operations)await assert.rejects(call(),/AUTHENTICATED_NATIVE_SESSION_REQUIRED/);assert.equal(reads,0);assert.equal(f.state.callers.length,0);
});
test('queued limit amount side and price cannot change through the original request',async()=>{
 const f=fixture(),connection=await f.runtime.connect(f.grant,who()),request=intent();
 const pending=f.runtime.limitOrder(connection.connectionId,who(),request);request.amount='2';request.side='sell';request.price='2';await pending;
 assert.equal(f.state.orderIntent.amount,'1');assert.equal(f.state.orderIntent.side,'buy');assert.equal(f.state.orderIntent.price,'1');assert(Object.isFrozen(f.state.orderIntent));
});
test('invalid queued order cannot become valid by editing its original request',async()=>{
 const f=fixture(),connection=await f.runtime.connect(f.grant,who()),request={...intent(),market:'OTHER/PAIR'};
 const pending=f.runtime.limitOrder(connection.connectionId,who(),request);request.market='A/B';await assert.rejects(pending,/UNAUTHORIZED_ORDER/);assert.equal(f.state.placed,0);
});
test('queued swap amount slippage and deadline retain invocation values',async()=>{
 const f=fixture('swap'),connection=await f.runtime.connect(f.grant,who()),request={id:intent().id,amountIn:'1',slippageBps:1,deadline:5000,action:'sell'};
 const pending=f.runtime.swap(connection.connectionId,who(),request);request.amountIn='2';request.slippageBps=50;request.deadline=9000;request.action='swap';await pending;
 assert.equal(f.state.swapIntent.amountIn,'1');assert.equal(f.state.swapIntent.slippageBps,1);assert.equal(f.state.swapIntent.deadline,5000);assert(Object.isFrozen(f.state.swapIntent));
});
test('invalid queued swap cannot acquire an allowed amount through later edits',async()=>{
 const f=fixture('swap'),connection=await f.runtime.connect(f.grant,who()),request={id:intent().id,amountIn:'99',slippageBps:1,deadline:5000};
 const pending=f.runtime.swap(connection.connectionId,who(),request);request.amountIn='1';await assert.rejects(pending,/SWAP_LIMIT_EXCEEDED/);assert.equal(f.state.submitted,0);
});
test('runtime request getters never execute before queueing or adapter invocation',async()=>{
 const f=fixture(),connection=await f.runtime.connect(f.grant,who()),request=intent();let reads=0;
 Object.defineProperty(request,'amount',{enumerable:true,get(){reads++;return '1';}});await assert.rejects(f.runtime.limitOrder(connection.connectionId,who(),request),/UNAUTHORIZED_ORDER/);
 const g=fixture('swap'),swapConnection=await g.runtime.connect(g.grant,who()),swapRequest={id:intent().id,amountIn:'1',slippageBps:1};
 Object.defineProperty(swapRequest,'amountIn',{enumerable:true,get(){reads++;return '1';}});await assert.rejects(g.runtime.swap(swapConnection.connectionId,who(),swapRequest),/SWAP_LIMIT_EXCEEDED/);assert.equal(reads,0);assert.equal(f.state.placed+g.state.submitted,0);
});
const swapIntent=()=>({id:intent().id,amountIn:'1',slippageBps:1,deadline:5000});
test('builder-owned plan mutation during reservation cannot change submitted data',async()=>{
 const f=fixture('swap'),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state.buildPlan={exchangeId:'uniswap',tokenIn:'A',tokenOut:'B'};
 f.state.reservePause=async()=>{entered.resolve();await gate.promise;};const pending=f.runtime.swap(connection.connectionId,who(),swapIntent());await entered.promise;
 f.state.buildPlan.tokenOut='changed';gate.resolve();await pending;assert.equal(f.state.submittedPlan.tokenOut,'B');assert(Object.isFrozen(f.state.submittedPlan));
});
test('prepared bundle mutation during reservation cannot change nested submitted plan',async()=>{
 const f=fixture('swap'),bundle={plan:{exchangeId:'uniswap',tokenIn:'A',tokenOut:'B'},approvals:[{amount:'1'}]};let frozenInput=false;
 f.state.prepare=async(plan,context)=>{frozenInput=Object.isFrozen(plan)&&Object.isFrozen(context)&&Object.isFrozen(context.intent);return bundle;};
 const connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state.reservePause=async()=>{entered.resolve();await gate.promise;};
 const pending=f.runtime.swap(connection.connectionId,who(),swapIntent());await entered.promise;bundle.plan.tokenOut='changed';bundle.approvals[0].amount='99';gate.resolve();await pending;
 assert(frozenInput);assert.equal(f.state.submittedPlan.plan.tokenOut,'B');assert.equal(f.state.submittedPlan.approvals[0].amount,'1');assert(Object.isFrozen(f.state.submittedPlan.plan));
});
test('prepared venue substitution is denied before reservation or submit',async()=>{
 const f=fixture('swap');let reservations=0;f.state.prepare=async()=>({plan:{exchangeId:'other-venue',tokenIn:'A',tokenOut:'B'}});f.state.reservePause=async()=>{reservations++;};
 const connection=await f.runtime.connect(f.grant,who());await assert.rejects(f.runtime.swap(connection.connectionId,who(),swapIntent()),/SWAP_EXCHANGE_MISMATCH/);assert.equal(reservations,0);assert.equal(f.state.submitted,0);
});
test('provider plan getters cannot execute before reservation or submit',async()=>{
 const f=fixture('swap');let reads=0;f.state.buildPlan={exchangeId:'uniswap'};Object.defineProperty(f.state.buildPlan,'tokenIn',{enumerable:true,get(){reads++;return 'A';}});
 const connection=await f.runtime.connect(f.grant,who());await assert.rejects(f.runtime.swap(connection.connectionId,who(),swapIntent()),/INVALID_SWAP_TRANSACTION/);assert.equal(reads,0);assert.equal(f.state.submitted,0);
});
test('disconnect during plan construction prevents new reservation and submission',async()=>{
 const f=fixture('swap'),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();let reservations=0;
 f.state.buildPause=async()=>{entered.resolve();await gate.promise;};f.state.reservePause=async()=>{reservations++;};
 const pending=f.runtime.swap(connection.connectionId,who(),swapIntent()),denial=assert.rejects(pending,/UNKNOWN_AGENT_CONNECTION/);
 await entered.promise;await f.runtime.disconnect(connection.connectionId,who());gate.resolve();await denial;assert.equal(reservations,0);assert.equal(f.state.submitted,0);
});
test('provider order identity cannot change while submitted journal record awaits',async()=>{
 const f=fixture(),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state.orderResult={id:'public-order',extra:'discarded'};
 f.state.recordPause=async()=>{entered.resolve();await gate.promise;};const pending=f.runtime.limitOrder(connection.connectionId,who(),intent());await entered.promise;
 f.state.orderResult.id='changed-order';gate.resolve();const result=await pending;assert.equal(result.order.id,'public-order');assert.deepEqual(result.order,{id:'public-order'});assert(Object.isFrozen(result.order));assert.equal(f.state.records[0].reference,result.order.id);
});
test('provider swap identity cannot change while submitted journal record awaits',async()=>{
 const f=fixture('swap'),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state.swapResult={hash:'public-hash'};
 f.state.recordPause=async()=>{entered.resolve();await gate.promise;};const pending=f.runtime.swap(connection.connectionId,who(),swapIntent());await entered.promise;
 f.state.swapResult.hash='changed-hash';gate.resolve();const result=await pending;assert.equal(result.result.hash,'public-hash');assert(Object.isFrozen(result.result));assert.equal(f.state.records[0].reference,result.result.hash);
});
test('provider status mutation cannot diverge from the reconciled observation',async()=>{
 const f=fixture(),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state.observation={id:'public-order',symbol:'A/B',status:'open',filled:0,remaining:1};
 f.state.reconcilePause=async()=>{entered.resolve();await gate.promise;};const pending=f.runtime.orderStatus(connection.connectionId,who(),'public-order');await entered.promise;
 f.state.observation.status='closed';f.state.observation.filled=99;gate.resolve();const result=await pending;assert.equal(result.status,'open');assert.equal(result.filled,0);assert.equal(result.status,f.state.reconciledStatus);
});
test('malformed execution result getters cause fixed uncertainty without access or retry',async()=>{
 let reads=0;const f=fixture(),connection=await f.runtime.connect(f.grant,who());f.state.orderResult={};Object.defineProperty(f.state.orderResult,'id',{enumerable:true,get(){reads++;return 'public-order';}});
 await assert.rejects(f.runtime.limitOrder(connection.connectionId,who(),intent()),/ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(f.state.placed,1);assert.equal(f.state.records[0].status,'uncertain');
 const g=fixture('swap'),swapConnection=await g.runtime.connect(g.grant,who());g.state.swapResult={};Object.defineProperty(g.state.swapResult,'hash',{enumerable:true,get(){reads++;return 'public-hash';}});
 await assert.rejects(g.runtime.swap(swapConnection.connectionId,who(),swapIntent()),/SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(g.state.submitted,1);assert.equal(reads,0);
});
test('conflicting swap identities remain uncertain and cannot trigger a retry',async()=>{
 const f=fixture('swap'),connection=await f.runtime.connect(f.grant,who());f.state.swapResult={hash:'public-hash',signature:'other-signature'};
 await assert.rejects(f.runtime.swap(connection.connectionId,who(),swapIntent()),/SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(f.state.submitted,1);assert.equal(f.state.records[0].status,'uncertain');assert.equal(f.state.records[0].reference,null);
});
test('cancellation identity stays frozen during post-cancel authorization',async()=>{
 const f=fixture(),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state.cancelResult={id:'public-order',extra:'discarded'};
 f.state.cancelHook=async()=>{f.state.pause=async()=>{entered.resolve();await gate.promise;};};
 const pending=f.runtime.cancelOrder(connection.connectionId,who(),'public-order');await entered.promise;f.state.cancelResult.id='changed-order';gate.resolve();
 const result=await pending;assert.deepEqual(result,{id:'public-order'});assert(Object.isFrozen(result));assert.equal(f.state.canceled,1);
});
test('malformed cancellation getter returns fixed uncertainty without reading it or retrying',async()=>{
 const f=fixture(),connection=await f.runtime.connect(f.grant,who());let reads=0;f.state.cancelResult={};Object.defineProperty(f.state.cancelResult,'id',{enumerable:true,get(){reads++;return 'public-order';}});
 await assert.rejects(f.runtime.cancelOrder(connection.connectionId,who(),'public-order'),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(reads,0);assert.equal(f.state.canceled,1);
});
test('cancellation response for a different order remains uncertain',async()=>{
 const f=fixture(),connection=await f.runtime.connect(f.grant,who());f.state.cancelResult={id:'other-order'};
 await assert.rejects(f.runtime.cancelOrder(connection.connectionId,who(),'public-order'),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(f.state.canceled,1);
});
test('disconnect while cancellation is in flight cannot return success',async()=>{
 const f=fixture(),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state.cancelPause=async()=>{entered.resolve();await gate.promise;};
 const pending=f.runtime.cancelOrder(connection.connectionId,who(),'public-order'),denial=assert.rejects(pending,/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
 await entered.promise;await f.runtime.disconnect(connection.connectionId,who());gate.resolve();await denial;assert.equal(f.state.canceled,1);
});
test('known order reference survives submitted-journal failure without a history activity',async()=>{
 const f=fixture(),connection=await f.runtime.connect(f.grant,who());f.state.recordHook=async row=>{if(row.status==='submitted')throw Error('SYNTHETIC_STORE_FAILURE');};
 await assert.rejects(f.runtime.limitOrder(connection.connectionId,who(),intent()),/ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
 assert.deepEqual(f.state.records.map(row=>[row.status,row.reference]),[['submitted','public-order'],['uncertain','public-order']]);assert.equal(f.state.placed,1);
});
test('known reference is journaled before submitted-history failure',async()=>{
 const f=fixture('limit-order','live'),connection=await f.runtime.connect(f.grant,who());f.state.historyHook=row=>{if(row.status==='submitted')throw Error('SYNTHETIC_HISTORY_FAILURE');return Promise.resolve();};
 await assert.rejects(f.runtime.limitOrder(connection.connectionId,who(),intent()),/ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
 assert.equal(f.state.records[0].status,'submitted');assert.equal(f.state.records[0].reference,'public-order');assert.equal(f.state.records.at(-1).reference,'public-order');assert.equal(f.state.placed,1);
});
test('clock rollback during recovery cannot hide a known order or leak a different error',async()=>{
 const f=fixture('limit-order','live'),connection=await f.runtime.connect(f.grant,who());f.state.afterPlace=async()=>{f.state.time=999;};
 await assert.rejects(f.runtime.limitOrder(connection.connectionId,who(),intent()),/ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
 assert.equal(f.state.records[0].reference,'public-order');assert.equal(f.state.records.at(-1).reference,'public-order');assert.equal(f.state.history.at(-1).status,'uncertain');assert.equal(f.state.history.at(-1).reference,'public-order');assert.equal(f.state.history.at(-1).updatedAt,1000);
});
test('clock rollback during recovery cannot hide a known swap identity',async()=>{
 const f=fixture('swap','live'),connection=await f.runtime.connect(f.grant,who());f.state.afterSubmit=async()=>{f.state.time=999;};
 await assert.rejects(f.runtime.swap(connection.connectionId,who(),swapIntent()),/SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
 assert.equal(f.state.records[0].reference,'public-hash');assert.equal(f.state.records.at(-1).reference,'public-hash');assert.equal(f.state.history.at(-1).reference,'public-hash');assert.equal(f.state.submitted,1);
});
test('hung uncertain journal write does not skip history and recovery is bounded',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture('limit-order','live'),connection=await f.runtime.connect(f.grant,who()),journalEntered=deferred(),historyEntered=deferred(),gate=deferred();
 f.state.recordHook=async row=>{if(row.status==='submitted')throw Error('SYNTHETIC_STORE_FAILURE');journalEntered.resolve();await gate.promise;};f.state.historyHook=row=>{if(row.status==='uncertain')historyEntered.resolve();return Promise.resolve();};
 const pending=f.runtime.limitOrder(connection.connectionId,who(),intent()),denial=assert.rejects(pending,/ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);await journalEntered.promise;await historyEntered.promise;
 context.mock.timers.tick(5000);await denial;gate.resolve();await Promise.resolve();assert.equal(f.state.placed,1);assert.equal(f.state.history.at(-1).reference,'public-order');assert.equal(f.state.records.at(-1).reference,'public-order');
});
test('initial pending-history failure returns fixed uncertainty without submission or diagnostic reads',async()=>{
 for(const kind of ['limit-order','swap']){
  const f=fixture(kind,'live'),connection=await f.runtime.connect(f.grant,who());let reads=0;
  f.state.historyHook=row=>{if(row.status==='pending')throw {get message(){reads++;throw Error('must not read');}};return Promise.resolve();};
  const pending=kind==='swap'?f.runtime.swap(connection.connectionId,who(),swapIntent()):f.runtime.limitOrder(connection.connectionId,who(),intent());
  await assert.rejects(pending,kind==='swap'?/SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/:/ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(reads,0);assert.equal(f.state.placed+f.state.submitted,0);assert.equal(f.state.records[0].reference,null);
 }
});
const flush=()=>new Promise(resolve=>setImmediate(resolve));
test('reservation storage timeout cannot resume local dispatch after late completion',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});
 for(const kind of ['limit-order','swap']){
  const f=fixture(kind),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state.reservePause=async()=>{entered.resolve();await gate.promise;};
  const pending=kind==='swap'?f.runtime.swap(connection.connectionId,who(),swapIntent()):f.runtime.limitOrder(connection.connectionId,who(),intent()),denial=assert.rejects(pending,kind==='swap'?/SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/:/ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
  await entered.promise;context.mock.timers.tick(15000);await denial;gate.resolve();await flush();assert.equal(f.state.placed+f.state.submitted,0);
 }
});
test('pending history timeout cannot resume dispatch after late completion',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});
 for(const kind of ['limit-order','swap']){
  const f=fixture(kind,'live'),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state.historyHook=async row=>{if(row.status==='pending'){entered.resolve();await gate.promise;}};
  const pending=kind==='swap'?f.runtime.swap(connection.connectionId,who(),swapIntent()):f.runtime.limitOrder(connection.connectionId,who(),intent()),denial=assert.rejects(pending,kind==='swap'?/SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/:/ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
  await entered.promise;context.mock.timers.tick(15000);await denial;gate.resolve();await flush();assert.equal(f.state.placed+f.state.submitted,0);assert.equal(f.state.records.at(-1).reference,null);
 }
});
test('submitted journal timeout retains known identity without resubmitting',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});
 for(const kind of ['limit-order','swap']){
  const f=fixture(kind),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state.recordHook=async row=>{if(row.status==='submitted'){entered.resolve();await gate.promise;}};
  const pending=kind==='swap'?f.runtime.swap(connection.connectionId,who(),swapIntent()):f.runtime.limitOrder(connection.connectionId,who(),intent()),denial=assert.rejects(pending,kind==='swap'?/SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/:/ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
  await entered.promise;context.mock.timers.tick(15000);await denial;gate.resolve();await flush();assert.equal(f.state.placed+f.state.submitted,1);assert.equal(f.state.records.at(-1).reference,kind==='swap'?'public-hash':'public-order');assert.equal(f.state.records.at(-1).status,'uncertain');
 }
});
test('submitted history timeout retains journal identity without resubmitting',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});
 for(const kind of ['limit-order','swap']){
  const f=fixture(kind,'live'),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state.historyHook=async row=>{if(row.status==='submitted'){entered.resolve();await gate.promise;}};
  const pending=kind==='swap'?f.runtime.swap(connection.connectionId,who(),swapIntent()):f.runtime.limitOrder(connection.connectionId,who(),intent()),denial=assert.rejects(pending,kind==='swap'?/SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/:/ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
  await entered.promise;context.mock.timers.tick(15000);await denial;gate.resolve();await flush();assert.equal(f.state.placed+f.state.submitted,1);assert.equal(f.state.records[0].reference,kind==='swap'?'public-hash':'public-order');
 }
});
test('nonvoid storage acknowledgment cannot authorize local dispatch',async()=>{
 for(const kind of ['limit-order','swap']){
  const f=fixture(kind),connection=await f.runtime.connect(f.grant,who());f.state.reserveValue=true;
  const pending=kind==='swap'?f.runtime.swap(connection.connectionId,who(),swapIntent()):f.runtime.limitOrder(connection.connectionId,who(),intent());await assert.rejects(pending,kind==='swap'?/SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/:/ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(f.state.placed+f.state.submitted,0);
 }
});
test('reservation write diagnostics cannot escape through direct runtime errors',async()=>{
 for(const kind of ['limit-order','swap']){
  const f=fixture(kind),connection=await f.runtime.connect(f.grant,who());let reads=0;f.state.reservePause=async()=>{throw {get message(){reads++;throw Error('must not read');}};};
  const pending=kind==='swap'?f.runtime.swap(connection.connectionId,who(),swapIntent()):f.runtime.limitOrder(connection.connectionId,who(),intent());await assert.rejects(pending,kind==='swap'?/SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/:/ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(reads,0);assert.equal(f.state.placed+f.state.submitted,0);
 }
});
for(const method of ['limitOrder','swap','cancelOrder'])test('queued '+method+' expires before late dispatch',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture(),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();let armed=true;
 f.state.afterPlace=async()=>{if(armed){armed=false;entered.resolve();await gate.promise;}};
 const first=f.runtime.limitOrder(connection.connectionId,who(),intent());await entered.promise;
 const target=method==='swap'?await f.runtime.connect({...f.grant,id:'public-swap-grant',kind:'swap'},who()):connection;
 const pending=method==='swap'?f.runtime.swap(target.connectionId,who(),swapIntent()):method==='cancelOrder'?f.runtime.cancelOrder(target.connectionId,who(),'public-order'):f.runtime.limitOrder(target.connectionId,who(),{...intent(),id:'11111111-1111-4111-8111-111111111112'});
 let settled=false;const outcome=pending.then(value=>{settled=true;return {value};},error=>{settled=true;return {error};});
 try{
  context.mock.timers.tick(15000);await flush();assert.equal(settled,true);const result=await outcome;
  assert.match(result.error?.message??'',method==='swap'?/SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/:method==='cancelOrder'?/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/:/ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
 }finally{gate.resolve();await first;await outcome;await flush();}
 assert.equal(f.state.placed,1);assert.equal(f.state.submitted,0);assert.equal(f.state.canceled,0);
});
const runTrade=(f,connection,kind)=>kind==='swap'?f.runtime.swap(connection.connectionId,who(),swapIntent()):f.runtime.limitOrder(connection.connectionId,who(),intent());
const uncertainFor=kind=>kind==='swap'?/SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/:/ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/;
for(const [title,hook] of [['grant verification','pause'],['exchange permissions','permissionPause'],['fee reservation','feeReservePause'],['fee assertion','feeAssertPause']])test('pre-dispatch '+title+' timeout cannot advance after late completion',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});
 for(const kind of ['limit-order','swap']){
  const f=fixture(kind),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state[hook]=async()=>{entered.resolve();await gate.promise;};
  const pending=runTrade(f,connection,kind),denial=assert.rejects(pending,uncertainFor(kind));await entered.promise;context.mock.timers.tick(15000);await denial;
  gate.resolve();await flush();assert.equal(f.state.placed+f.state.submitted,0);
 }
});
test('plan build timeout cannot advance after late completion',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture('swap'),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();
 f.state.buildPause=async()=>{entered.resolve();await gate.promise;};const pending=runTrade(f,connection,'swap'),denial=assert.rejects(pending,uncertainFor('swap'));await entered.promise;context.mock.timers.tick(15000);await denial;
 gate.resolve();await flush();assert.equal(f.state.submitted,0);assert.equal(f.state.records,undefined);
});
test('plan preparation timeout cannot advance after late completion',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture('swap'),entered=deferred(),gate=deferred();
 f.state.prepare=async()=>{entered.resolve();await gate.promise;return {plan:{exchangeId:'uniswap',tokenIn:'A',tokenOut:'B'}};};const connection=await f.runtime.connect(f.grant,who());
 const pending=runTrade(f,connection,'swap'),denial=assert.rejects(pending,uncertainFor('swap'));await entered.promise;context.mock.timers.tick(15000);await denial;gate.resolve();await flush();assert.equal(f.state.submitted,0);
});
test('fee binding timeout retains known identity without resubmitting',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});
 for(const kind of ['limit-order','swap']){
  const f=fixture(kind),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state.feeSubmittedPause=async()=>{entered.resolve();await gate.promise;};
  const pending=runTrade(f,connection,kind),denial=assert.rejects(pending,uncertainFor(kind));await entered.promise;context.mock.timers.tick(15000);await denial;
  gate.resolve();await flush();assert.equal(f.state.placed+f.state.submitted,1);assert.equal(f.state.records.at(-1).reference,kind==='swap'?'public-hash':'public-order');
 }
});
test('grant and permission callbacks must return literal true before dispatch',async()=>{
 for(const kind of ['limit-order','swap'])for(const field of ['grantResult','permissionResult']){
  const f=fixture(kind),connection=await f.runtime.connect(f.grant,who());f.state[field]={verified:true};
  await assert.rejects(runTrade(f,connection,kind),field==='grantResult'?/TRADING_GRANT_REVOKED/:/TRADE_ONLY_PERMISSION_VERIFICATION_REQUIRED/);assert.equal(f.state.placed+f.state.submitted,0);
 }
});
test('nonvoid fee assertion acknowledgment cannot authorize dispatch',async()=>{
 for(const kind of ['limit-order','swap']){
  const f=fixture(kind),connection=await f.runtime.connect(f.grant,who());f.state.feeAssertValue=true;
  await assert.rejects(runTrade(f,connection,kind),uncertainFor(kind));assert.equal(f.state.placed+f.state.submitted,0);
 }
});
test('late nested grant verification cannot start the next authorization phase',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});
 for(const kind of ['limit-order','swap']){
  const f=fixture(kind),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();let grants=0,permissions=0;
  f.state.pause=async()=>{if(++grants===2){entered.resolve();await gate.promise;}};f.state.permissionPause=async()=>{permissions++;};
  const pending=runTrade(f,connection,kind),denial=assert.rejects(pending,uncertainFor(kind));await entered.promise;context.mock.timers.tick(15000);await denial;gate.resolve();await flush();assert.equal(grants,2);assert.equal(permissions,1);assert.equal(f.state.placed+f.state.submitted,0);
 }
});
for(const [method,hook] of [['checkConnection','probePause'],['checkFeeAuthorization','feeCheckPause']])test('bounded '+method+' cannot resume authorization after a late response',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture(),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state[hook]=async()=>{entered.resolve();await gate.promise;};
 const pending=f.runtime[method](connection.connectionId,who()),denial=assert.rejects(pending,/TEE_PROTECTED_EXECUTION_UNCERTAIN/);await entered.promise;const calls=f.state.callers.length;
 context.mock.timers.tick(15000);await denial;gate.resolve();await flush();assert.equal(f.state.callers.length,calls);
});
test('status provider timeout cannot trigger late journal reconciliation',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture(),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state.orderPause=async()=>{entered.resolve();await gate.promise;};
 const pending=f.runtime.orderStatus(connection.connectionId,who(),'public-order'),denial=assert.rejects(pending,/ORDER_RECONCILIATION_MISMATCH/);await entered.promise;context.mock.timers.tick(15000);await denial;
 gate.resolve();await flush();assert.equal(f.state.reconciledStatus,undefined);assert.equal(f.state.feeObservations??0,0);
});
test('status reconciliation timeout cannot trigger a later fee observation',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture(),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state.reconcilePause=async()=>{entered.resolve();await gate.promise;};
 const pending=f.runtime.orderStatus(connection.connectionId,who(),'public-order'),denial=assert.rejects(pending,/ORDER_RECONCILIATION_MISMATCH/);await entered.promise;context.mock.timers.tick(15000);await denial;
 gate.resolve();await flush();assert.equal(f.state.feeObservations??0,0);
});
test('fee observation timeout is deferred and does not independently block cancellation',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture(),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state.feeObservePause=async()=>{entered.resolve();await gate.promise;};
 const pending=f.runtime.cancelOrder(connection.connectionId,who(),'public-order');await entered.promise;context.mock.timers.tick(15000);const result=await pending;
 assert.equal(result.id,'public-order');assert.equal(f.state.canceled,1);gate.resolve();await flush();assert.equal(f.state.canceled,1);
});
test('batch reconciliation shares retirement and cannot advance on a late status',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture(),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state.orderPause=async()=>{entered.resolve();await gate.promise;};
 const pending=f.runtime.reconcileTrackedOrders(connection.connectionId,who()),denial=assert.rejects(pending,/ORDER_RECONCILIATION_MISMATCH/);await entered.promise;context.mock.timers.tick(15000);await denial;
 gate.resolve();await flush();assert.equal(f.state.reconciledStatus,undefined);assert.equal(f.state.feeObservations??0,0);assert.equal(f.state.orderQueries,1);
});
test('cancellation preparation timeout cannot dispatch a later cancellation',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture(),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state.orderPause=async()=>{entered.resolve();await gate.promise;};
 const pending=f.runtime.cancelOrder(connection.connectionId,who(),'public-order'),denial=assert.rejects(pending,/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);await entered.promise;context.mock.timers.tick(15000);await denial;
 gate.resolve();await flush();assert.equal(f.state.canceled,0);
});
test('post-cancel authorization timeout cannot publish a late success',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture(),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();
 f.state.cancelHook=async()=>{f.state.pause=async()=>{entered.resolve();await gate.promise;};};
 const pending=f.runtime.cancelOrder(connection.connectionId,who(),'public-order'),denial=assert.rejects(pending,/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);await entered.promise;context.mock.timers.tick(15000);await denial;
 gate.resolve();await flush();assert.equal(f.state.canceled,1);
});
test('intent lookup timeout cannot begin a later provider query',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture(),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();
 f.state.intentsHook=async()=>{entered.resolve();await gate.promise;return [{providerId:'public-order',status:'submitted'}];};
 const pending=f.runtime.orderStatus(connection.connectionId,who(),'public-order'),denial=assert.rejects(pending,/ORDER_RECONCILIATION_MISMATCH/);await entered.promise;context.mock.timers.tick(15000);await denial;
 gate.resolve();await flush();assert.equal(f.state.orderQueries??0,0);
});
test('status callback diagnostics cannot escape the read boundary',async()=>{
 const f=fixture(),connection=await f.runtime.connect(f.grant,who());let reads=0;f.state.orderPause=async()=>{throw {get message(){reads++;throw Error('must not read');}};};
 await assert.rejects(f.runtime.orderStatus(connection.connectionId,who(),'public-order'),/ORDER_RECONCILIATION_MISMATCH/);assert.equal(reads,0);
});

for(const hook of ['pause','feeCheckPause','credentialPause','factoryPause','probePause','permissionPause'])test('connect '+hook+' timeout cannot publish after late completion',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture(),entered=deferred(),gate=deferred();f.state[hook]=async()=>{entered.resolve();await gate.promise;};
 const pending=f.runtime.connect(f.grant,who()),denial=assert.rejects(pending,/TEE_PROTECTED_EXECUTION_UNCERTAIN/);await entered.promise;context.mock.timers.tick(15000);await denial;
 gate.resolve();await flush();assert.equal(f.state.placed+f.state.submitted,0);
 if(['factoryPause','probePause','permissionPause'].includes(hook))assert.equal(f.state.closed,1);else assert.equal(f.state.factories??0,0);
});
test('connect authorization requires literal true',async()=>{
 for(const field of ['grantResult','permissionResult']){const f=fixture();f.state[field]={verified:true};await assert.rejects(f.runtime.connect(f.grant,who()),field==='grantResult'?/OWNER_DEVICE_AUTHORIZATION_REQUIRED/:/TRADE_ONLY_PERMISSION_VERIFICATION_REQUIRED/);assert.equal(f.state.closed,field==='grantResult'?0:1);}
});
test('connect provider diagnostic rejection stays fixed during cleanup',async()=>{
 const f=fixture();let reads=0;f.state.probePause=async()=>{throw {get message(){reads++;throw Error('unread');}};};
 await assert.rejects(f.runtime.connect(f.grant,who()),/TEE_PROTECTED_EXECUTION_UNCERTAIN/);assert.equal(reads,0);assert.equal(f.state.closed,1);
});

test('journal getters cannot trigger status queries or cancellation',async()=>{
 for(const method of ['orderStatus','reconcileTrackedOrders','cancelOrder']){const f=fixture(),connection=await f.runtime.connect(f.grant,who());let reads=0;const row={status:'submitted'};Object.defineProperty(row,'providerId',{enumerable:true,get(){reads++;return 'public-order';}});f.state.intentsHook=()=>[row];
 await assert.rejects(f.runtime[method](connection.connectionId,who(),'public-order'),/ORDER_RECONCILIATION_MISMATCH/);assert.equal(reads,0);assert.equal(f.state.orderQueries??0,0);assert.equal(f.state.canceled,0);}
});
test('batch reconciliation uses detached rows across authorization waits',async()=>{
 const f=fixture(),connection=await f.runtime.connect(f.grant,who()),rows=[{providerId:'public-order',status:'submitted'}];let reads=0;
 Object.defineProperty(rows,'filter',{get(){reads++;throw Error('unread');}});f.state.intentsHook=()=>rows;
 assert.deepEqual(await f.runtime.reconcileTrackedOrders(connection.connectionId,who()),{checked:1});assert.equal(reads,0);assert.equal(f.state.orderQueries,1);
});

test('invalid order identifiers are denied before grant or provider callbacks',async()=>{
 for(const method of ['orderStatus','cancelOrder'])for(const value of ['',undefined,null,1,{},'with space','x'.repeat(161)]){
  const f=fixture(),connection=await f.runtime.connect(f.grant,who()),calls=f.state.callers.length;await assert.rejects(f.runtime[method](connection.connectionId,who(),value),/UNKNOWN_ORDER/);
  assert.equal(f.state.callers.length,calls);assert.equal(f.state.orderQueries??0,0);assert.equal(f.state.canceled,0);
 }
});
test('terminal order observations never dispatch cancellation',async()=>{
 for(const status of ['closed','canceled','expired','rejected']){const f=fixture(),connection=await f.runtime.connect(f.grant,who());f.state.observation={id:'public-order',symbol:'A/B',status};
 await assert.rejects(f.runtime.cancelOrder(connection.connectionId,who(),'public-order'),/ORDER_CANCEL_NOT_SUPPORTED/);assert.equal(f.state.canceled,0);assert.equal(f.state.reconciledStatus,status);}
});

test('cancel diagnostic rejection cannot expose getters or retry dispatch',async()=>{
 const f=fixture(),connection=await f.runtime.connect(f.grant,who());let reads=0;f.state.cancelPause=async()=>{throw {get message(){reads++;throw Error('unread');},get stack(){reads++;throw Error('unread');}};};
 await assert.rejects(f.runtime.cancelOrder(connection.connectionId,who(),'public-order'),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
 await flush();assert.equal(reads,0);assert.equal(f.state.canceled,1);assert.equal(f.state.placed+f.state.submitted,0);
});
test('stalled dispatched cancellation retains serialization while queued order expires',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture(),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();
 f.state.cancelPause=async()=>{entered.resolve();await gate.promise;};const cancellation=f.runtime.cancelOrder(connection.connectionId,who(),'public-order');await entered.promise;
 const queued=f.runtime.limitOrder(connection.connectionId,who(),intent()),denial=assert.rejects(queued,/ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
 try{context.mock.timers.tick(15000);await denial;assert.equal(f.state.placed,0);assert.equal(f.state.canceled,1);}
 finally{gate.resolve();await cancellation;await queued.catch(()=>{});}
 await flush();assert.equal(f.state.placed,0);assert.equal(f.state.canceled,1);
});
test('disconnect during cancellation prevents a late successful acknowledgment',async()=>{
 const f=fixture(),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();f.state.cancelPause=async()=>{entered.resolve();await gate.promise;};
 const pending=f.runtime.cancelOrder(connection.connectionId,who(),'public-order'),denial=assert.rejects(pending,/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);await entered.promise;
 await f.runtime.disconnect(connection.connectionId,who());gate.resolve();await denial;await flush();assert.equal(f.state.closed,1);assert.equal(f.state.canceled,1);
 await assert.rejects(f.runtime.checkConnection(connection.connectionId,who()),/UNKNOWN_AGENT_CONNECTION/);
});

test('paged monitoring advances a bounded cursor and wraps without full-history reads',async()=>{
 const f=fixture('limit-order','paper',true),connection=await f.runtime.connect(f.grant,who()),cursors=[];
 f.state.intentsHook=()=>{throw Error('NO_HISTORY');};f.state.pageHook=(account,grant,after)=>{cursors.push(after);return after===''?{rows:Array.from({length:5},(_,i)=>({intentId:'intent-'+i,providerId:'public-order',status:'submitted'})),nextCursor:'intent-4'}:{rows:[],nextCursor:''};};
 await f.runtime.reconcileTrackedOrders(connection.connectionId,who());await f.runtime.reconcileTrackedOrders(connection.connectionId,who());await f.runtime.reconcileTrackedOrders(connection.connectionId,who());assert.deepEqual(cursors,['','intent-4','']);assert.equal(f.state.orderQueries,2);
});
test('paged monitoring rejects cursor regression before querying providers',async()=>{
 const f=fixture('limit-order','paper',true),connection=await f.runtime.connect(f.grant,who());f.state.pageHook=()=>({rows:[{intentId:'i',providerId:'public-order',status:'submitted'}],nextCursor:'wrong'});
 await assert.rejects(f.runtime.reconcileTrackedOrders(connection.connectionId,who()),/ORDER_RECONCILIATION_MISMATCH/);assert.equal(f.state.orderQueries??0,0);
});

test('overlapping monitor requests cannot start a second local journal scan',async()=>{
 for(const paging of [false,true]){
  const f=fixture('limit-order','paper',paging),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();let scans=0;
  const scan=async()=>{scans++;entered.resolve();await gate.promise;return paging?{rows:[],nextCursor:''}:[];};if(paging)f.state.pageHook=scan;else f.state.intentsHook=scan;
  const first=f.runtime.reconcileTrackedOrders(connection.connectionId,who());await entered.promise;
  const second=f.runtime.reconcileTrackedOrders(connection.connectionId,who()).then(()=>({success:true}),error=>({error:error.message}));await flush();const before=scans;
  gate.resolve();await first;const result=await second;assert.match(result.error??'',/ORDER_RECONCILIATION_MISMATCH/);assert.equal(before,1);assert.equal(scans,1);
 }
});
test('failed monitor scan releases local admission for the next refresh',async()=>{
 const f=fixture('limit-order','paper',true),connection=await f.runtime.connect(f.grant,who());f.state.pageHook=()=>{throw Error('SYNTHETIC_READ_FAILURE');};
 await assert.rejects(f.runtime.reconcileTrackedOrders(connection.connectionId,who()),/ORDER_RECONCILIATION_MISMATCH/);f.state.pageHook=()=>({rows:[],nextCursor:''});
 assert.deepEqual(await f.runtime.reconcileTrackedOrders(connection.connectionId,who()),{checked:0});
});

test('empty monitor result cannot publish success after revocation during read',async()=>{
 for(const paging of [false,true]){const f=fixture('limit-order','paper',paging),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();
 const scan=async()=>{entered.resolve();await gate.promise;return paging?{rows:[],nextCursor:''}:[];};if(paging)f.state.pageHook=scan;else f.state.intentsHook=scan;
 const pending=f.runtime.reconcileTrackedOrders(connection.connectionId,who()),denial=assert.rejects(pending,/TRADING_GRANT_REVOKED/);await entered.promise;f.state.grantResult=false;gate.resolve();await denial;assert.equal(f.state.orderQueries??0,0);}
});
test('empty monitor result cannot publish success after connection removal',async()=>{
 for(const paging of [false,true]){const f=fixture('limit-order','paper',paging),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();
 const scan=async()=>{entered.resolve();await gate.promise;return paging?{rows:[],nextCursor:''}:[];};if(paging)f.state.pageHook=scan;else f.state.intentsHook=scan;
 const pending=f.runtime.reconcileTrackedOrders(connection.connectionId,who()),denial=assert.rejects(pending,/UNKNOWN_AGENT_CONNECTION/);await entered.promise;await f.runtime.disconnect(connection.connectionId,who());gate.resolve();await denial;assert.equal(f.state.closed,1);}
});
test('cached terminal page still requires final current authorization',async()=>{
 const f=fixture('limit-order','paper',true),connection=await f.runtime.connect(f.grant,who());const page={rows:[{intentId:'i',providerId:'public-order',status:'submitted'}],nextCursor:''};f.state.pageHook=()=>page;f.state.observation={id:'public-order',symbol:'A/B',status:'closed'};
 await f.runtime.reconcileTrackedOrders(connection.connectionId,who());assert.equal(f.state.orderQueries,1);const entered=deferred(),gate=deferred();f.state.pageHook=async()=>{entered.resolve();await gate.promise;return page;};
 const pending=f.runtime.reconcileTrackedOrders(connection.connectionId,who()),denial=assert.rejects(pending,/TRADING_GRANT_REVOKED/);await entered.promise;f.state.grantResult=false;gate.resolve();await denial;assert.equal(f.state.orderQueries,1);
});

test('live cancellation denies dispatch without durable reservation service',async()=>{
 const f=fixture('limit-order','live'),connection=await f.runtime.connect(f.grant,who());try{await assert.rejects(f.runtime.cancelOrder(connection.connectionId,who(),'public-order'),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(f.state.canceled,0);}finally{await f.runtime.disconnect(connection.connectionId,who());}
});
test('live cancellation reserves immutable scope before dispatch and rechecks authorization',async()=>{
 const f=fixture('limit-order','live',false,true),connection=await f.runtime.connect(f.grant,who());try{f.state.cancelReservePause=async()=>{assert.equal(f.state.canceled,0);f.state.grantResult=false;};await assert.rejects(f.runtime.cancelOrder(connection.connectionId,who(),'public-order'),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.deepEqual(f.state.cancelReservationArgs,['public-account','public-grant','public-order']);assert.equal(f.state.canceled,0);}finally{await f.runtime.disconnect(connection.connectionId,who());}
});
test('late cancellation reservation cannot resume live dispatch',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture('limit-order','live',false,true),connection=await f.runtime.connect(f.grant,who()),entered=deferred(),gate=deferred();try{f.state.cancelReservePause=async()=>{entered.resolve();await gate.promise;};const pending=f.runtime.cancelOrder(connection.connectionId,who(),'public-order'),denial=assert.rejects(pending,/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);await entered.promise;context.mock.timers.tick(15000);await denial;gate.resolve();await flush();assert.equal(f.state.canceled,0);assert.equal(f.state.cancelReservations,1);}finally{gate.resolve();await f.runtime.disconnect(connection.connectionId,who());}
});

test('live cancellation dispatch requires a void reservation acknowledgment',async()=>{
 for(const value of [undefined,true]){const f=fixture('limit-order','live',false,true),connection=await f.runtime.connect(f.grant,who());f.state.cancelReserveValue=value;try{if(value===undefined){const result=await f.runtime.cancelOrder(connection.connectionId,who(),'public-order');assert.equal(result.id,'public-order');assert.equal(f.state.canceled,1);}else{await assert.rejects(f.runtime.cancelOrder(connection.connectionId,who(),'public-order'),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(f.state.canceled,0);}assert.equal(f.state.cancelReservations,1);}finally{await f.runtime.disconnect(connection.connectionId,who());}}
});

test('live cancellation journals acknowledgment before post-dispatch authorization failure',async()=>{
 const f=fixture('limit-order','live',false,true),connection=await f.runtime.connect(f.grant,who());try{f.state.cancelHook=async()=>{f.state.grantResult=false;};await assert.rejects(f.runtime.cancelOrder(connection.connectionId,who(),'public-order'),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(f.state.canceled,1);assert(f.state.cancelObservations.every(args=>args[3]==='acknowledged'));assert(f.state.cancelObservations.length>=1);}finally{await f.runtime.disconnect(connection.connectionId,who());}
});
test('live cancellation callback failure records uncertainty without retry',async()=>{
 const f=fixture('limit-order','live',false,true),connection=await f.runtime.connect(f.grant,who());try{f.state.cancelPause=async()=>{throw Error('SYNTHETIC_PROVIDER_FAILURE');};await assert.rejects(f.runtime.cancelOrder(connection.connectionId,who(),'public-order'),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.deepEqual(f.state.cancelObservations,[['public-account','public-grant','public-order','uncertain']]);assert.equal(f.state.canceled,1);}finally{await f.runtime.disconnect(connection.connectionId,who());}
});
test('failed cancellation acknowledgment storage recovery retains acknowledged fact',async()=>{
 const f=fixture('limit-order','live',false,true),connection=await f.runtime.connect(f.grant,who());let calls=0;try{f.state.cancelRecordHook=async()=>{if(++calls===1)throw Error('SYNTHETIC_STORE_FAILURE');};await assert.rejects(f.runtime.cancelOrder(connection.connectionId,who(),'public-order'),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(calls,2);assert(f.state.cancelObservations.every(args=>args[3]==='acknowledged'));assert.equal(f.state.canceled,1);}finally{await f.runtime.disconnect(connection.connectionId,who());}
});
