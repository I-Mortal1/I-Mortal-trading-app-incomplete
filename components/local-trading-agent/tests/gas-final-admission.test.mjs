// I_Mortal synthetic backend and submit callbacks; NO signer, keys or network.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {WalletGasAuthorization,walletPaidDexSubmission} from '../src/wallet-gas-authorization.mjs';
function fixture(){
 const state={assertions:0,submits:0,current:true,time:1000};
 const backend={reserve:async input=>{state.reserveInput=input;return {protocol:'imortal-wallet-gas-reserved-v1',scopeDigest:input.scopeDigest,reservationRef:'a'.repeat(64),payerRef:'b'.repeat(64),expiresAt:2000,feeMarkupUnits:'0',maximumNetworkFeeUnits:'10',networkFeeAsset:'native'};},assertReserved:async()=>{state.assertions++;await state.assertHook?.();return true;},bindSubmission:async input=>{state.bound=input;await state.bindPause?.();return true;}};
 const gate=new WalletGasAuthorization({backend,clock:()=>state.time});
 const args={venue:'uniswap',network:'public-network',wallet:'public-wallet',plan:{tokenIn:'A',tokenOut:'B'},authorization:{intentId:'public-intent'},validate:async(scope,reservation)=>{state.scope=scope;state.reservation=reservation;return state.current;},submit:async(scope,reservation)=>{state.submits++;state.submitScope=scope;state.submitReservation=reservation;return state.result??{hash:'public-hash'};}};
 return {state,backend,gate,args};
}
test('native validation changing during final reservation check prevents submission',async()=>{
 const f=fixture();f.state.assertHook=async()=>{if(f.state.assertions===2)f.state.current=false;};
 await assert.rejects(f.gate.execute(f.args),/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);assert.equal(f.state.submits,0);
});
test('final validation expiry denies submission after the last awaited check',async()=>{
 const f=fixture();let validations=0;f.args.validate=async()=>{if(++validations===3)f.state.time=2000;return true;};
 await assert.rejects(f.gate.execute(f.args),/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);assert.equal(f.state.submits,0);
});
test('backend validation and submit receive deeply immutable public scope',async()=>{
 const f=fixture();assert.deepEqual(await f.gate.execute(f.args),{hash:'public-hash'});
 for(const value of [f.state.reserveInput,f.state.reserveInput.scope,f.state.scope,f.state.scope.plan,f.state.reservation,f.state.submitScope,f.state.submitReservation,f.state.bound])assert(Object.isFrozen(value));
 assert.equal(f.state.scope,f.state.submitScope);
});
test('provider identity remains stable while bindSubmission awaits',async()=>{
 const f=fixture();f.state.result={hash:'public-hash',extra:'discarded'};let enter,release;const began=new Promise(resolve=>{enter=resolve;}),gate=new Promise(resolve=>{release=resolve;});
 f.state.bindPause=async()=>{enter();await gate;};const pending=f.gate.execute(f.args);await began;f.state.result.hash='changed';release();const result=await pending;
 assert.deepEqual(result,{hash:'public-hash'});assert.equal(f.state.bound.reference,'public-hash');assert(Object.isFrozen(result));
});
test('active backend reservation fields cannot execute getters',async()=>{
 const f=fixture();let reads=0;const reserve=f.backend.reserve;f.backend.reserve=async input=>{const value=await reserve(input);Object.defineProperty(value,'expiresAt',{enumerable:true,get(){reads++;return 2000;}});return value;};
 const gate=new WalletGasAuthorization({backend:f.backend,clock:()=>1000});await assert.rejects(gate.execute(f.args),/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);assert.equal(reads,0);assert.equal(f.state.submits,0);
});
test('malformed submitted identity remains uncertain without getter access or retry',async()=>{
 const f=fixture();let reads=0;f.state.result={};Object.defineProperty(f.state.result,'hash',{enumerable:true,get(){reads++;return 'public-hash';}});
 await assert.rejects(f.gate.execute(f.args),/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);await assert.rejects(f.gate.execute(f.args),/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);assert.equal(f.state.submits,1);assert.equal(reads,0);
});
test('backend method replacement during final validation denies before submission',async()=>{
 const f=fixture();let checks=0;f.args.validate=async()=>{if(++checks===3)f.backend.assertReserved=async()=>true;return true;};
 await assert.rejects(f.gate.execute(f.args),/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);assert.equal(f.state.submits,0);
});
function deferred(){let resolve;const promise=new Promise(yes=>{resolve=yes;});return {promise,resolve};}
const tick=()=>new Promise(resolve=>setImmediate(resolve));
for(const target of [1,2,3])test('validation phase '+target+' timeout cannot advance after a late result',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture(),entered=deferred(),gate=deferred();let phase=0;
 f.args.validate=async()=>{if(++phase===target){entered.resolve();await gate.promise;}return true;};
 const pending=f.gate.execute(f.args),denial=assert.rejects(pending,/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);await entered.promise;
 context.mock.timers.tick(15000);await denial;gate.resolve();await tick();assert.equal(f.state.submits,0);assert.equal(phase,target);
 await assert.rejects(f.gate.execute(f.args),/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);assert.equal(phase,target);
});
test('reservation timeout cannot advance to submit after a late backend result',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture(),entered=deferred(),gate=deferred(),reserve=f.backend.reserve;
 f.backend.reserve=async input=>{entered.resolve();await gate.promise;return reserve(input);};const authority=new WalletGasAuthorization({backend:f.backend,clock:()=>1000});
 const pending=authority.execute(f.args),denial=assert.rejects(pending,/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);await entered.promise;context.mock.timers.tick(15000);await denial;
 gate.resolve();await tick();assert.equal(f.state.submits,0);assert.equal(f.state.assertions,0);
});
test('submit timeout remains uncertain and late identity cannot trigger binding or retry',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture(),entered=deferred(),gate=deferred();
 f.args.submit=async()=>{f.state.submits++;entered.resolve();await gate.promise;return {hash:'public-hash'};};
 const pending=f.gate.execute(f.args),denial=assert.rejects(pending,/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);await entered.promise;context.mock.timers.tick(15000);await denial;
 gate.resolve();await tick();assert.equal(f.state.bound,undefined);await assert.rejects(f.gate.execute(f.args),/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);assert.equal(f.state.submits,1);
});
test('binding timeout cannot become a late success',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture(),entered=deferred(),gate=deferred();
 f.backend.bindSubmission=async input=>{f.state.bound=input;entered.resolve();await gate.promise;return true;};const authority=new WalletGasAuthorization({backend:f.backend,clock:()=>1000});
 const pending=authority.execute(f.args),denial=assert.rejects(pending,/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);await entered.promise;context.mock.timers.tick(15000);await denial;
 gate.resolve();await tick();assert.equal(f.state.submits,1);assert.equal(f.state.bound.reference,'public-hash');
});
test('wrapper validator thenables cannot execute getters',async()=>{
 const f=fixture();let reads=0;f.args.validate=()=>({get then(){reads++;throw Error('active');}});
 await assert.rejects(walletPaidDexSubmission({...f.args,driver:{gasAuthorization:f.gate,verifyWalletGasPlan:async()=>true}}),/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);assert.equal(reads,0);assert.equal(f.state.submits,0);
});
test('wrapper late validator cannot start the next native verification',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const f=fixture(),entered=deferred(),gate=deferred();let checks=0,walletChecks=0;
 f.args.validate=async()=>{if(++checks===2){entered.resolve();await gate.promise;}return true;};
 const pending=walletPaidDexSubmission({...f.args,driver:{gasAuthorization:f.gate,verifyWalletGasPlan:async()=>{walletChecks++;return true;}}}),denial=assert.rejects(pending,/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);
 await entered.promise;context.mock.timers.tick(15000);await denial;gate.resolve();await tick();assert.equal(walletChecks,0);assert.equal(f.state.submits,0);
});
