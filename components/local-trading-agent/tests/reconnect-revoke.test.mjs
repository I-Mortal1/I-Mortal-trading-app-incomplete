// I_Mortal actual service logic with inert, mocked composition. NO custody proof.
import {mock,test} from 'node:test';
import assert from 'node:assert/strict';
let fixture, legacyConstructions=0;
const id='11111111-1111-4111-8111-111111111111';
const caller={accountId:'public-account',agentId:'public-agent',ownerDeviceId:'public-device',sessionId:'public-session'};
const grant={version:1,id:'public-grant',...caller,exchangeId:'uniswap',network:'Base',mode:'live',expiresAt:61000};
const snapshot=()=>({connectionId:id,exchangeId:'uniswap',expiresAt:61000,connected:true});
mock.module('../src/storage.mjs',{namedExports:{canonical:JSON.stringify,digest:()=> 'public-digest',EncryptedCredentialStore:class{constructor(){legacyConstructions++;}},TradingStore:class{
 constructor(){legacyConstructions++;}
 saveApprovedSession(value){fixture.saved=value;fixture.saveHook?.();if(fixture.saveError)throw fixture.saveError;} approvedSession(){return fixture.stored??structuredClone(grant);} close(){}
}}});
mock.module('../src/authority.mjs',{namedExports:{DeviceGrantAuthority:class{
 async verifyGrant(value){fixture.verified=value;return fixture.verify();} revoke(){fixture.revokes++;if(fixture.revokeError)throw fixture.revokeError;}
}}});
mock.module('../src/device-enrollment.mjs',{namedExports:{DeviceTradingEnrollment:class{async initialize(){}retire(){}}}});
mock.module('../src/transaction-history.mjs',{namedExports:{EncryptedTransactionHistory:class{},transactionRecord:()=>({})}});
mock.module('../src/runtime.mjs',{namedExports:{LocalTradingAgent:class{
 constructor(){legacyConstructions++;}
 async connect(value){fixture.connects++;fixture.connectedGrant=value;await fixture.connectGate?.();return snapshot();}
 async checkConnection(){return fixture.check();}
 async limitOrder(connectionId,who,value){fixture.orderInput=value;fixture.orders=(fixture.orders??0)+1;await fixture.orderPause?.();return {order:{id:'public-order'}};}
 async swap(connectionId,who,value){fixture.swapInput=value;fixture.swaps=(fixture.swaps??0)+1;return {result:{hash:'public-fixture-hash'}};}
 async disconnect(){fixture.disconnects++;fixture.onDisconnect?.();await fixture.disconnectGate;if(fixture.disconnectError)throw fixture.disconnectError;return {connected:false};}
}}});
const {TradingConnectionService}=await import('../src/service.mjs');
function setup({liveExecutionEnabled=false}={}){
 fixture={liveAllowed:liveExecutionEnabled,connects:0,disconnects:0,revokes:0,verify:async()=>true,check:async()=>snapshot()};
 const service=new TradingConnectionService({path:'inert-no-file',ownerDeviceId:caller.ownerDeviceId,developmentLocalExecution:true,nativeHost:{
 get liveExecutionEnabled(){return fixture.liveAllowed;},credentialEncryptionKey(){throw Error('NO_KEY_ACCESS_IN_FIXTURE');},
 authenticateCaller:async session=>{await fixture.authenticate?.(session);return fixture.identity??{...caller,...(session==='other'?{accountId:'other-account'}:{})};},
 verifiedOwner:async()=>{await fixture.ownerCheck?.();return {hardwareVerified:true,walletOwner:true};},confirmCredentialBinding:async()=>false
 }});
 return service;
}
function deferred(){let resolve;const promise=new Promise(yes=>{resolve=yes;});return {promise,resolve};}
const uncertain=error=>error.message==='TEE_PROTECTED_EXECUTION_UNCERTAIN';
test('reconnect cannot publish a checked connection after scoped stop',async()=>{
 const service=setup();await service.connect('owner',grant);const entered=deferred(),gate=deferred();
 fixture.check=async()=>{entered.resolve();await gate.promise;return snapshot();};
 const pending=service.reconnect('owner',{exchangeId:'uniswap',network:'Base'}),denial=assert.rejects(pending,uncertain);
 await entered.promise;await service.stop('owner');gate.resolve();await denial;assert.equal(fixture.disconnects,1);
});
test('reconnect cannot publish an entry removed by independent disconnect',async()=>{
 const service=setup();await service.connect('owner',grant);const entered=deferred(),gate=deferred();
 fixture.check=async()=>{entered.resolve();await gate.promise;return snapshot();};
 const pending=service.reconnect('owner',{exchangeId:'uniswap',network:'Base'}),denial=assert.rejects(pending,uncertain);
 await entered.promise;await service.disconnect('owner',id);gate.resolve();await denial;
});
test('stop during grant verification prevents reconnect fallback from creating a connection',async()=>{
 const service=setup(),entered=deferred(),gate=deferred();fixture.verify=async()=>{entered.resolve();await gate.promise;return true;};
 const pending=service.reconnect('owner',{exchangeId:'uniswap',network:'Base'}),denial=assert.rejects(pending,uncertain);
 await entered.promise;await service.stop('owner');gate.resolve();await denial;assert.equal(fixture.connects,0);
});
test('ordinary current reconnect and new explicit fallback still work in inert composition',async()=>{
 const service=setup();assert.equal((await service.reconnect('owner',{exchangeId:'uniswap',network:'Base'})).resumed,true);
 assert.equal((await service.reconnect('owner',{exchangeId:'uniswap',network:'Base'})).connectionId,id);assert.equal(fixture.connects,1);
});
test('stop during fallback authentication invalidates the inherited reconnect ticket',async()=>{
 const service=setup(),entered=deferred(),gate=deferred();let calls=0;
 fixture.authenticate=async()=>{if(++calls===2){entered.resolve();await gate.promise;}};
 const pending=service.reconnect('owner',{exchangeId:'uniswap',network:'Base'}),denial=assert.rejects(pending,uncertain);
 await entered.promise;await service.stop('owner');gate.resolve();await denial;assert.equal(fixture.connects,0);
});
test('failed durable revoke still removes the local entry and attempts disconnect',async()=>{
 const service=setup();await service.connect('owner',grant);let reads=0;
 fixture.revokeError={get message(){reads++;throw Error('must not read');}};
 await assert.rejects(service.revoke('owner',id),uncertain);assert.equal(fixture.disconnects,1);assert.equal(fixture.revokes,1);assert.equal(reads,0);
 assert.deepEqual(await service.status('owner'),[]);await assert.rejects(service.revoke('owner',id),/UNKNOWN_AGENT_CONNECTION/);assert.equal(fixture.disconnects,1);
});
test('wrong account cannot revoke or disconnect another local entry',async()=>{
 const service=setup();await service.connect('owner',grant);
 await assert.rejects(service.revoke('other',id),/UNKNOWN_AGENT_CONNECTION/);assert.equal(fixture.revokes,0);assert.equal(fixture.disconnects,0);
 assert.deepEqual(await service.revoke('owner',id),{connectionId:id,connected:false});assert.equal(fixture.revokes,1);assert.equal(fixture.disconnects,1);
});
test('disconnect failure following revoke remains uncertain with no local entry',async()=>{
 const service=setup();await service.connect('owner',grant);fixture.disconnectError={get message(){throw Error('must not read');}};
 await assert.rejects(service.revoke('owner',id),uncertain);assert.deepEqual(await service.status('owner'),[]);assert.equal(fixture.revokes,1);
});
test('status cannot publish rows removed while grant verification is pending',async()=>{
 const service=setup();await service.connect('owner',grant);const entered=deferred(),gate=deferred();fixture.verify=async()=>{entered.resolve();await gate.promise;return true;};
 const pending=service.status('owner'),denial=assert.rejects(pending,uncertain);await entered.promise;await service.disconnect('owner',id);gate.resolve();await denial;
});
test('status cannot publish active rows after scoped stop during verification',async()=>{
 const service=setup();await service.connect('owner',grant);const entered=deferred(),gate=deferred();fixture.verify=async()=>{entered.resolve();await gate.promise;return true;};
 const pending=service.status('owner'),denial=assert.rejects(pending,uncertain);await entered.promise;await service.stop('owner');gate.resolve();await denial;
});
test('status cannot publish rows after service close during verification',async()=>{
 const service=setup();await service.connect('owner',grant);const entered=deferred(),gate=deferred();fixture.verify=async()=>{entered.resolve();await gate.promise;return true;};
 const pending=service.status('owner'),denial=assert.rejects(pending,uncertain);await entered.promise;await service.close();gate.resolve();await denial;
});
test('host identity mutation during owner lookup cannot redirect account selection',async()=>{
 const service=setup();await service.connect('owner',grant);fixture.identity={...caller};const entered=deferred(),gate=deferred();
 fixture.ownerCheck=async()=>{entered.resolve();await gate.promise;};const pending=service.status('owner');await entered.promise;
 fixture.identity.accountId='changed-account';gate.resolve();const rows=await pending;assert.equal(rows.length,1);assert.equal(rows[0].connectionId,id);
});
test('connect snapshots grant before caller authentication and retains one immutable value',async()=>{
 const service=setup(),source={...grant,deviceApproval:{modality:'public-fixture'}};const entered=deferred(),gate=deferred();
 fixture.authenticate=async()=>{entered.resolve();await gate.promise;};const pending=service.connect('owner',source);await entered.promise;
 source.network='changed-network';source.deviceApproval.modality='changed';gate.resolve();await pending;
 assert.equal(fixture.connectedGrant.network,'Base');assert.equal(fixture.connectedGrant.deviceApproval.modality,'public-fixture');
 assert.equal(fixture.saved,fixture.connectedGrant);assert(Object.isFrozen(fixture.saved));assert(Object.isFrozen(fixture.saved.deviceApproval));
});
test('grant mutation while runtime connect waits cannot poison saved grant or status',async()=>{
 const service=setup(),source={...grant};const entered=deferred(),gate=deferred();fixture.connectGate=async()=>{entered.resolve();await gate.promise;};
 const pending=service.connect('owner',source);await entered.promise;source.exchangeId='changed-venue';gate.resolve();await pending;
 assert.equal(fixture.saved.exchangeId,'uniswap');assert.equal((await service.status('owner'))[0].exchangeId,'uniswap');
});
test('reconnect detaches store-owned grant before asynchronous verification',async()=>{
 const service=setup();fixture.stored={...grant};const entered=deferred(),gate=deferred();fixture.verify=async()=>{entered.resolve();await gate.promise;return true;};
 const pending=service.reconnect('owner',{exchangeId:'uniswap',network:'Base'});await entered.promise;fixture.stored.network='changed-network';gate.resolve();await pending;
 assert.equal(fixture.verified.network,'Base');assert.equal(fixture.saved.network,'Base');assert(Object.isFrozen(fixture.verified));
});
test('failed session persistence removes local access and attempts cleanup without reading diagnostics',async()=>{
 const service=setup();let reads=0;fixture.saveError={get message(){reads++;throw Error('must not read');},get stack(){reads++;throw Error('must not read');}};
 await assert.rejects(service.connect('owner',grant),uncertain);assert.equal(fixture.disconnects,1);assert.equal(reads,0);
 assert.deepEqual(await service.status('owner'),[]);await service.close();assert.equal(fixture.disconnects,1);
});
test('failed cleanup after persistence failure remains uncertain with no published entry',async()=>{
 const service=setup();fixture.saveError=Error('SYNTHETIC_STORE_FAILURE');fixture.disconnectError={get message(){throw Error('must not read');}};
 await assert.rejects(service.connect('owner',grant),uncertain);assert.equal(fixture.disconnects,1);assert.deepEqual(await service.status('owner'),[]);
});
test('close reentered during synchronous persistence prevents late publication',async()=>{
 const service=setup();let closing;fixture.saveHook=()=>{closing=service.close();};
 await assert.rejects(service.connect('owner',grant),uncertain);await closing;assert.equal(fixture.disconnects,1);
 await assert.rejects(service.status('owner'),/AUTHENTICATED_NATIVE_SESSION_REQUIRED/);
});
test('pending cleanup after persistence failure times out without retry or late publication',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const service=setup();fixture.saveError=Error('SYNTHETIC_STORE_FAILURE');
 let release;fixture.disconnectGate=new Promise(resolve=>{release=resolve;});const entered=deferred();fixture.onDisconnect=()=>{entered.resolve();};
 const pending=service.connect('owner',grant),denial=assert.rejects(pending,uncertain);await entered.promise;
 assert.deepEqual(await service.status('owner'),[]);context.mock.timers.tick(5000);await denial;release();await Promise.resolve();assert.equal(fixture.disconnects,1);
});
const limitIntent=()=>({id:'11111111-1111-4111-8111-111111111111',market:'A/B',side:'buy',amount:'1',price:'1'});
test('service limit captures immutable intent before owner authentication awaits',async()=>{
 const service=setup({liveExecutionEnabled:true});await service.connect('owner',grant);const request=limitIntent(),entered=deferred(),gate=deferred();
 fixture.authenticate=async()=>{entered.resolve();await gate.promise;};const pending=service.limitOrder('owner',id,request);await entered.promise;
 request.amount='2';request.price='3';request.side='sell';gate.resolve();await pending;
 assert.equal(fixture.orderInput.amount,'1');assert.equal(fixture.orderInput.price,'1');assert.equal(fixture.orderInput.side,'buy');assert(Object.isFrozen(fixture.orderInput));
});
test('service swap captures action amount and deadline before owner authentication awaits',async()=>{
 const service=setup({liveExecutionEnabled:true});await service.connect('owner',grant);const request={id,amountIn:'1',slippageBps:1,deadline:5000,action:'sell'},entered=deferred(),gate=deferred();
 fixture.authenticate=async()=>{entered.resolve();await gate.promise;};const pending=service.swap('owner',id,request);await entered.promise;
 request.amountIn='2';request.slippageBps=50;request.deadline=9000;request.action='swap';gate.resolve();await pending;
 assert.deepEqual(fixture.swapInput,{id,amountIn:'1',slippageBps:1,deadline:5000,action:'sell'});assert(Object.isFrozen(fixture.swapInput));
});
test('paper order service entry also snapshots intent before authentication',async()=>{
 const service=setup();await service.connect('owner',{...grant,mode:'paper'});const request=limitIntent(),entered=deferred(),gate=deferred();
 fixture.authenticate=async()=>{entered.resolve();await gate.promise;};const pending=service.delegatedPaperOrder('owner',id,request);await entered.promise;
 request.amount='2';gate.resolve();await pending;assert.equal(fixture.orderInput.amount,'1');assert(Object.isFrozen(fixture.orderInput));
});
test('all three service intent entries deny getters without authentication or runtime calls',async()=>{
 const service=setup({liveExecutionEnabled:true});let reads=0,auth=0;fixture.authenticate=async()=>{auth++;};
 for(const method of ['limitOrder','delegatedPaperOrder']){
  const request=limitIntent();Object.defineProperty(request,'amount',{enumerable:true,get(){reads++;return '1';}});
  await assert.rejects(service[method]('owner',id,request),/UNAUTHORIZED_ORDER/);
 }
 const request={id,amountIn:'1',slippageBps:1};Object.defineProperty(request,'amountIn',{enumerable:true,get(){reads++;return '1';}});
 await assert.rejects(service.swap('owner',id,request),/SWAP_LIMIT_EXCEEDED/);assert.equal(reads,0);assert.equal(auth,0);assert.equal(fixture.orders??0,0);assert.equal(fixture.swaps??0,0);
});
test('disabled live service paths remain denied before intent hooks or authentication',async()=>{
 const service=setup();let reads=0,auth=0;fixture.authenticate=async()=>{auth++;};const request=new Proxy({},{get(){reads++;throw Error('active');}});
 await assert.rejects(service.limitOrder('owner',id,request),/LIVE_EXECUTION_DISABLED/);await assert.rejects(service.swap('owner',id,request),/LIVE_EXECUTION_DISABLED/);assert.equal(reads,0);assert.equal(auth,0);
});
test('paper result cannot publish after concurrent disconnect',async()=>{
 const service=setup();await service.connect('owner',{...grant,mode:'paper'});const entered=deferred(),gate=deferred();fixture.orderPause=async()=>{entered.resolve();await gate.promise;};
 const pending=service.delegatedPaperOrder('owner',id,limitIntent()),denial=assert.rejects(pending,uncertain);
 await entered.promise;await service.disconnect('owner',id);gate.resolve();await denial;assert.equal(fixture.orders,1);
});
test('paper result cannot publish after concurrent service close',async()=>{
 const service=setup();await service.connect('owner',{...grant,mode:'paper'});const entered=deferred(),gate=deferred();fixture.orderPause=async()=>{entered.resolve();await gate.promise;};
 const pending=service.delegatedPaperOrder('owner',id,limitIntent()),denial=assert.rejects(pending,uncertain);
 await entered.promise;await service.close();gate.resolve();await denial;
});
test('paper entry rejects a different account before runtime dispatch',async()=>{
 const service=setup();await service.connect('owner',{...grant,mode:'paper'});
 await assert.rejects(service.delegatedPaperOrder('other',id,limitIntent()),/UNKNOWN_AGENT_CONNECTION/);assert.equal(fixture.orders??0,0);
});
test('paper entry cannot dispatch against a live connection while live execution is disabled',async()=>{
 const service=setup();await service.connect('owner',grant);
 await assert.rejects(service.delegatedPaperOrder('owner',id,limitIntent()),/UNKNOWN_AGENT_CONNECTION/);assert.equal(fixture.orders??0,0);
});
function requestFor(method){return method==='limitOrder'?limitIntent():{id,amountIn:'1',slippageBps:1,deadline:5000};}
function pauseNextAuthentication(){
 const entered=deferred(),gate=deferred();let armed=true;fixture.authenticate=async()=>{if(armed){armed=false;entered.resolve();await gate.promise;}};return {entered:entered.promise,release:gate.resolve};
}
test('execution disabled during authentication prevents both trade dispatches',async()=>{
 for(const method of ['limitOrder','swap']){
  const service=setup({liveExecutionEnabled:true});await service.connect('owner',grant);const pause=pauseNextAuthentication();
  const pending=service[method]('owner',id,requestFor(method)),denial=assert.rejects(pending,/LIVE_EXECUTION_DISABLED/);await pause.entered;fixture.liveAllowed=false;pause.release();await denial;assert.equal((fixture.orders??0)+(fixture.swaps??0),0);
 }
});
test('disconnect during authentication prevents both trade dispatches',async()=>{
 for(const method of ['limitOrder','swap']){
  const service=setup({liveExecutionEnabled:true});await service.connect('owner',grant);const pause=pauseNextAuthentication();
  const pending=service[method]('owner',id,requestFor(method)),denial=assert.rejects(pending,/UNKNOWN_AGENT_CONNECTION/);await pause.entered;await service.disconnect('owner',id);pause.release();await denial;assert.equal((fixture.orders??0)+(fixture.swaps??0),0);
 }
});
test('scoped stop during authentication prevents both trade dispatches',async()=>{
 for(const method of ['limitOrder','swap']){
  const service=setup({liveExecutionEnabled:true});await service.connect('owner',grant);const pause=pauseNextAuthentication();
  const pending=service[method]('owner',id,requestFor(method)),denial=assert.rejects(pending,/UNKNOWN_AGENT_CONNECTION/);await pause.entered;await service.stop('owner');pause.release();await denial;assert.equal((fixture.orders??0)+(fixture.swaps??0),0);
 }
});
test('wrong account cannot reach runtime trade methods through service',async()=>{
 const service=setup({liveExecutionEnabled:true});await service.connect('owner',grant);
 for(const method of ['limitOrder','swap'])await assert.rejects(service[method]('other',id,requestFor(method)),/UNKNOWN_AGENT_CONNECTION/);assert.equal((fixture.orders??0)+(fixture.swaps??0),0);
});
test('live service trade methods cannot dispatch a paper connection',async()=>{
 const service=setup({liveExecutionEnabled:true});await service.connect('owner',{...grant,mode:'paper'});
 for(const method of ['limitOrder','swap'])await assert.rejects(service[method]('owner',id,requestFor(method)),/UNKNOWN_AGENT_CONNECTION/);assert.equal((fixture.orders??0)+(fixture.swaps??0),0);
});
test('same-id replacement during authentication cannot inherit a pending trade',async()=>{
 const service=setup({liveExecutionEnabled:true});await service.connect('owner',grant);const pause=pauseNextAuthentication();
 const pending=service.limitOrder('owner',id,limitIntent()),denial=assert.rejects(pending,/UNKNOWN_AGENT_CONNECTION/);await pause.entered;await service.disconnect('owner',id);await service.connect('owner',grant);pause.release();await denial;assert.equal(fixture.orders??0,0);
});

for(const method of ['disconnect','revoke']){
 test(`${method} acknowledges the exact connection only after cleanup completes`,async()=>{
  const service=setup();
  await service.connect('owner',grant);
  const entered=deferred(), release=deferred();
  fixture.onDisconnect=()=>entered.resolve();
  fixture.disconnectGate=release.promise;
  let acknowledged=false;
  const pending=service[method]('owner',id).then(result=>{acknowledged=true;return result;});
  await entered.promise;
  assert.equal(acknowledged,false);
  assert.deepEqual(await service.status('owner'),[]);
  release.resolve();
  assert.deepEqual(await pending,{connectionId:id,connected:false});
  assert.equal(fixture.disconnects,1);
 });
}

test('protected service admission denies storage and legacy execution before native callbacks',()=>{
 const before=legacyConstructions;
 let calls=0;
 const unused=()=>{calls++;throw Error('UNEXPECTED_FIXTURE_CALLBACK');};
 const options={
  path:'/nonexistent/i-mortal-regression.sqlite',
  ownerDeviceId:caller.ownerDeviceId,
  clock:unused,
  nativeHost:{verifiedOwner:unused,confirmCredentialBinding:unused,authenticateCaller:unused}
 };
 assert.throws(()=>new TradingConnectionService(options),{message:'PROTECTED_TRADING_STORAGE_REQUIRED'});
 assert.throws(()=>new TradingConnectionService({...options,developmentLocalExecution:true}),{message:'TEE_PROTECTED_EXECUTION_REQUIRED'});
 assert.throws(()=>new TradingConnectionService({
  ...options,nativeHost:{...options.nativeHost,credentialEncryptionKey:unused}
 }),{message:'NATIVE_HOST_INTEGRATION_REQUIRED'});
 assert.throws(()=>new TradingConnectionService({
  ...options,nativeHost:{...options.nativeHost,protectedDexConnectionGateway:{connect:unused},cexBrokerBackend:{connect:unused}}
 }),{message:'PROTECTED_TRADING_STORAGE_REQUIRED'});
 assert.equal(calls,0);
 assert.equal(legacyConstructions,before);
});
