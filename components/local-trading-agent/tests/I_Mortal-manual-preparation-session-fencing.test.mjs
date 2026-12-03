// I_Mortal unsigned preparation only; no key creation, approval or execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import {ChatTransactionCoordinator} from '../src/chat-transactions.mjs';
function fixture(stage,field='sessionId'){
 let caller={accountId:'public-account',agentId:'public-agent',ownerDeviceId:'public-device',sessionId:'public-session'};
 const counts={prepare:0,verifyPreparedExecution:0,verifyOneShotPolicy:0,forbidden:0};
 const change=()=>{caller={...caller,[field]:'different-public-identity'};};
 const signer={provider:'imortal-tee-hsm',purpose:'manual-wallet',keyAddress:'0x1111111111111111111111111111111111111111',keyFingerprint:'a'.repeat(64),keyRef:'projects/public-fixture/locations/us-central1/keyRings/public-ring/cryptoKeys/public-key/cryptoKeyVersions/1'};
 const intent={action:'send',network:'Ethereum',asset:'native',amount:'1',recipient:signer.keyAddress};
 const never=async()=>{counts.forbidden++;throw Error('UNEXPECTED_PROTECTED_OPERATION');};
 const executor=Object.fromEntries(['reserve','signViaTeeGateway','verifySignedExecution','prepareBroadcast','submit','record','verifyReceipt'].map(k=>[k,never]));
 executor.prepare=async captured=>{counts.prepare++;if(stage==='prepare')change();return {accountId:captured.accountId,ownerDeviceId:captured.ownerDeviceId,simulated:true,intent,payload:{publicValue:true},summary:'Public unsigned plan',expiresAt:160000};};
 executor.verifyPreparedExecution=async()=>{counts.verifyPreparedExecution++;if(stage==='verifyPreparedExecution')change();return true;};
 executor.verifyOneShotPolicy=async()=>{counts.verifyOneShotPolicy++;if(stage==='verifyOneShotPolicy')change();return true;};
 const host={liveExecutionEnabled:true,authenticateCaller:async()=>({...caller}),resolveManualExecutionSigner:async()=>{if(stage==='signer')change();return signer;},chatTransactions:executor,requestChatTransactionBiometric:never};
 const coordinator=new ChatTransactionCoordinator({nativeHost:host,clock:()=>100000,monotonicClock:()=>0,transactionHistory:{record:never}});
 return {counts,prepare:()=>coordinator.prepare('public',intent)};
}
for(const field of ['accountId','agentId','ownerDeviceId','sessionId']){
 test('I_Mortal '+field+' change during signer lookup stops simulation',async()=>{
  const f=fixture('signer',field);await assert.rejects(f.prepare(),/CHAT_APPROVAL_EXPIRED/);
  assert.deepEqual(f.counts,{prepare:0,verifyPreparedExecution:0,verifyOneShotPolicy:0,forbidden:0});
 });
}
test('I_Mortal caller change during simulation stops verification',async()=>{
 const f=fixture('prepare');await assert.rejects(f.prepare(),/CHAT_APPROVAL_EXPIRED/);
 assert.deepEqual(f.counts,{prepare:1,verifyPreparedExecution:0,verifyOneShotPolicy:0,forbidden:0});
});
test('I_Mortal caller change during prepared verification stops one-shot policy',async()=>{
 const f=fixture('verifyPreparedExecution');await assert.rejects(f.prepare(),/CHAT_APPROVAL_EXPIRED/);
 assert.deepEqual(f.counts,{prepare:1,verifyPreparedExecution:1,verifyOneShotPolicy:0,forbidden:0});
});
test('I_Mortal final policy change still prevents publishing a plan',async()=>{
 const f=fixture('verifyOneShotPolicy');await assert.rejects(f.prepare(),/CHAT_APPROVAL_EXPIRED/);
 assert.equal(f.counts.forbidden,0);
});
test('I_Mortal unchanged current caller can prepare without any signing',async()=>{
 const f=fixture(null),p=await f.prepare();assert.equal(p.submitted,false);assert.equal(p.requiresFreshBiometric,true);
 assert.deepEqual(f.counts,{prepare:1,verifyPreparedExecution:1,verifyOneShotPolicy:1,forbidden:0});
});
