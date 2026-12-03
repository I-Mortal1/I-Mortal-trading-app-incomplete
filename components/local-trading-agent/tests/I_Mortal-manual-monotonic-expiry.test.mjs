// I_Mortal public unsigned plans; no biometric, private key or execution fixture.
import test from 'node:test';
import assert from 'node:assert/strict';
import {ChatTransactionCoordinator} from '../src/chat-transactions.mjs';
function fixture(initialWall=100000){
 let wall=initialWall,tick=0,forbidden=0;
 const caller={accountId:'public-account',agentId:'public-agent',ownerDeviceId:'public-device',sessionId:'public-session'};
 const signer={provider:'imortal-tee-hsm',purpose:'manual-wallet',keyAddress:'0x1111111111111111111111111111111111111111',keyFingerprint:'a'.repeat(64),keyRef:'projects/public-fixture/locations/us-central1/keyRings/public-ring/cryptoKeys/public-key/cryptoKeyVersions/1'};
 const intent={action:'send',network:'Ethereum',asset:'native',amount:'1',recipient:signer.keyAddress};
 const never=async()=>{forbidden++;throw Error('UNEXPECTED_PROTECTED_OPERATION');};
 const executor=Object.fromEntries(['reserve','signViaTeeGateway','verifySignedExecution','prepareBroadcast','submit','record','verifyReceipt'].map(k=>[k,never]));
 executor.prepare=async()=>({accountId:caller.accountId,ownerDeviceId:caller.ownerDeviceId,simulated:true,intent,payload:{publicValue:true},summary:'Public unsigned plan',expiresAt:160000});
 executor.verifyPreparedExecution=async()=>true;executor.verifyOneShotPolicy=async()=>true;
 const host={liveExecutionEnabled:true,authenticateCaller:async()=>({...caller}),resolveManualExecutionSigner:async()=>signer,chatTransactions:executor,requestChatTransactionBiometric:never};
 const coordinator=new ChatTransactionCoordinator({nativeHost:host,clock:()=>wall,monotonicClock:()=>tick,transactionHistory:{record:never}});
 return {coordinator,host,executor,intent,advance:n=>{tick+=n;},setTick:n=>{tick=n;},setWall:n=>{wall=n;},get forbidden(){return forbidden;}};
}
test('I_Mortal frozen wall clock cannot retain an expired prepared plan',async()=>{
 const f=fixture(),plan=await f.coordinator.prepare('public',f.intent);f.advance(60000);
 await assert.rejects(f.coordinator.execute('public',plan.requestId),/CHAT_APPROVAL_EXPIRED/);assert.equal(f.forbidden,0);
});
test('I_Mortal delayed policy verification cannot publish an expired plan',async()=>{
 const f=fixture();f.executor.verifyOneShotPolicy=async()=>{f.advance(60000);return true;};
 await assert.rejects(f.coordinator.prepare('public',f.intent),/CHAT_APPROVAL_EXPIRED/);assert.equal(f.forbidden,0);
});
test('I_Mortal delayed native preparation cannot renew a frozen-clock plan',async()=>{
 const f=fixture(),prepare=f.executor.prepare;f.executor.prepare=async()=>{f.advance(60000);return prepare();};
 await assert.rejects(f.coordinator.prepare('public',f.intent),/CHAT_TRANSACTION_NOT_CONFIGURED/);assert.equal(f.forbidden,0);
});
test('I_Mortal invalid or backward elapsed clock denies before approval',async()=>{
 for(const tick of [-1,NaN,Infinity]){
  const f=fixture(),p=await f.coordinator.prepare('public',f.intent);f.setTick(tick);
  await assert.rejects(f.coordinator.execute('public',p.requestId),/TRUSTED_CURRENT_TIME_REQUIRED/);assert.equal(f.forbidden,0);
 }
 const f=fixture();f.setTick(10);const p=await f.coordinator.prepare('public',f.intent);f.setTick(9);
 await assert.rejects(f.coordinator.execute('public',p.requestId),/TRUSTED_CURRENT_TIME_REQUIRED/);assert.equal(f.forbidden,0);
});
test('I_Mortal ordinary preparation and wall-clock expiry remain intact',async()=>{
 const f=fixture(),p=await f.coordinator.prepare('public',f.intent);
 assert.equal(p.requiresFreshBiometric,true);assert.equal(p.submitted,false);f.setWall(160000);
 await assert.rejects(f.coordinator.execute('public',p.requestId),/CHAT_APPROVAL_EXPIRED/);assert.equal(f.forbidden,0);
});
test('I_Mortal repeated fractional elapsed advances are retained',async()=>{
 const f=fixture(),prepare=f.executor.prepare;
 f.executor.prepare=async()=>({...await prepare(),expiresAt:100001});
 f.executor.verifyOneShotPolicy=async()=>{f.advance(0.25);return true;};
 for(let i=0;i<3;i++)assert.equal((await f.coordinator.prepare('public',f.intent)).submitted,false);
 await assert.rejects(f.coordinator.prepare('public',f.intent),/CHAT_APPROVAL_EXPIRED/);
 assert.equal(f.forbidden,0);
});
test('I_Mortal tiny deltas at a large epoch accumulate from a fixed anchor',async()=>{
 const epoch=2**48,f=fixture(epoch),prepare=f.executor.prepare;
 f.executor.prepare=async()=>({...await prepare(),expiresAt:epoch+1});
 f.executor.verifyOneShotPolicy=async()=>{f.advance(1/32);return true;};
 // Each increment is below the epoch's ULP. A per-read epoch addition loses it.
 // Epoch rounding can conservatively expire within half an ULP of the limit.
 for(let i=0;i<30;i++)assert.equal((await f.coordinator.prepare('public',f.intent)).submitted,false);
 await assert.rejects(f.coordinator.prepare('public',f.intent));assert.equal(f.forbidden,0);
});
