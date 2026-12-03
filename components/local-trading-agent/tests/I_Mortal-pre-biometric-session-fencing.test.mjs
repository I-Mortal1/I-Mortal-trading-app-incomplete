// I_Mortal PUBLIC EC point fixtures only. No private keys or signatures exist.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createPublicKey} from 'node:crypto';
import {ChatTransactionCoordinator} from '../src/chat-transactions.mjs';
const publicPoint=x=>createPublicKey({key:Buffer.from('3039301306072a8648ce3d020106082a8648ce3d03010703220003'+x,'hex'),type:'spki',format:'der'});
const ownerPublic=publicPoint('6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296');
const approvalPublic=publicPoint('7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978');
function fixture(change){
 const initial={accountId:'public-account',agentId:'public-agent',ownerDeviceId:'public-device',sessionId:'public-session'};
 let caller={...initial},wall=100000,tick=0,prompts=0,execution=0;
 const signer={provider:'imortal-tee-hsm',purpose:'manual-wallet',keyAddress:'0x1111111111111111111111111111111111111111',keyFingerprint:'a'.repeat(64),keyRef:'projects/public-fixture/locations/us-central1/keyRings/public-ring/cryptoKeys/public-key/cryptoKeyVersions/1'};
 const intent={action:'send',network:'Ethereum',asset:'native',amount:'1',recipient:signer.keyAddress};
 const never=async()=>{execution++;throw Error('UNEXPECTED_EXECUTION');};
 const executor=Object.fromEntries(['reserve','signViaTeeGateway','verifySignedExecution','prepareBroadcast','submit','record','verifyReceipt'].map(k=>[k,never]));
 executor.prepare=async()=>({accountId:initial.accountId,ownerDeviceId:initial.ownerDeviceId,simulated:true,intent,payload:{publicValue:true},summary:'Public unsigned plan',expiresAt:160000});
 executor.verifyPreparedExecution=async()=>true;executor.verifyOneShotPolicy=async()=>true;
 const host={liveExecutionEnabled:true,authenticateCaller:async()=>({...caller}),resolveManualExecutionSigner:async()=>signer,chatTransactions:executor,
  verifiedOwner:async()=>({hardwareVerified:true,walletOwner:true,publicKey:ownerPublic}),
  verifiedTradingApprovalKey:async()=>{
   await Promise.resolve();
   if(change==='wall')wall=160000;else if(change==='elapsed')tick=60000;else if(change)caller={...caller,[change]:'changed-public-identity'};
   return {hardwareVerified:true,purpose:'trading-approval',accountId:initial.accountId,ownerDeviceId:initial.ownerDeviceId,biometricPerUse:true,biometricModality:'face-id',publicKey:approvalPublic};
  },
  requestChatTransactionBiometric:async()=>{prompts++;return Buffer.alloc(0);}
 };
 const coordinator=new ChatTransactionCoordinator({nativeHost:host,clock:()=>wall,monotonicClock:()=>tick,transactionHistory:{record:never}});
 return {coordinator,intent,get prompts(){return prompts;},get execution(){return execution;}};
}
for(const change of ['accountId','agentId','ownerDeviceId','sessionId','wall','elapsed']){
 test('I_Mortal '+change+' change during key lookup stops biometric prompt',async()=>{
  const f=fixture(change),p=await f.coordinator.prepare('public',f.intent);
  await assert.rejects(f.coordinator.execute('public',p.requestId),/CHAT_APPROVAL_EXPIRED/);
  assert.equal(f.prompts,0);assert.equal(f.execution,0);
  await assert.rejects(f.coordinator.execute('public',p.requestId),/CHAT_APPROVAL_EXPIRED/);
  assert.equal(f.prompts,0);assert.equal(f.execution,0);
 });
}
test('I_Mortal current unexpired request reaches prompt but unsigned response never executes',async()=>{
 const f=fixture(null),p=await f.coordinator.prepare('public',f.intent);
 await assert.rejects(f.coordinator.execute('public',p.requestId),/CHAT_BIOMETRIC_REQUIRED/);
 assert.equal(f.prompts,1);assert.equal(f.execution,0);
});
