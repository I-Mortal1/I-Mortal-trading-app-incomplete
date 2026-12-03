import test from 'node:test';
import assert from 'node:assert/strict';
import {createNativeWalletExecutor} from '../src/native-wallet-executor.mjs';
const address='0x1111111111111111111111111111111111111111';
for(const name of ['prepare','reserve','submit'])for(const kind of ['plain','getter','proxy','null','undefined','primitive'])test('I_Mortal actual executor '+name+' denies '+kind,async()=>{
 let callbacks=0,hooks=0;const forbidden=()=>{callbacks++;throw Error('CALLBACK_FORBIDDEN');};
 const nativeWallet=Object.fromEntries(['prepareExecution','verifyPreparedExecution','verifyExecutionPolicy','verifyDeploymentPolicy','verifyManualSignerBinding','signManualTransaction'].map(n=>[n,forbidden]));
 const provider=Object.fromEntries(['broadcastTransaction','getNetwork','getCode','getTransactionReceipt','getBlockNumber','getBlock'].map(n=>[n,forbidden]));
 const executor=createNativeWalletExecutor({nativeHost:{},nativeWallet,provider,journal:{reserve:forbidden,read:forbidden,transition:forbidden},clock:forbidden,recordVerifiedTransaction:forbidden,manifest:{accountId:'public-account',ownerDeviceId:'public-device',chainId:1,delegatedSigner:address},signerConfiguration:{provider:'imortal-tee-hsm',purpose:'manual-wallet',keyRef:'projects/public-fixture/locations/public-region/keyRings/public-ring/cryptoKeys/public-key/cryptoKeyVersions/1',keyFingerprint:'a'.repeat(64),accountId:'public-account',ownerDeviceId:'public-device',chainId:1,signerAddress:address}});
 const trap=()=>{hooks++;throw Error('PUBLIC_INPUT_HOOK');};
 const v=kind==='plain'?{}:kind==='getter'?Object.defineProperty({},'accountId',{get:trap}):kind==='proxy'?new Proxy({},{get:trap,getPrototypeOf:trap,ownKeys:trap}):kind==='null'?null:kind==='primitive'?42:undefined;
 await assert.rejects(executor[name](v,v,v),error=>error.message==='TEE_PROTECTED_EXECUTION_REQUIRED');assert.equal(hooks,0);assert.equal(callbacks,0);
});

const requestId='public-request';
const txHash='0x'+'b'.repeat(64),blockHash='0x'+'c'.repeat(64);

function reconciliationFixture(change){
 const who={accountId:'public-account',ownerDeviceId:'public-device',sessionId:'public-session',agentId:'public-agent'};
 const row={request_id:requestId,account:who.accountId,device:who.ownerDeviceId,session:who.sessionId,
  plan_digest:'d'.repeat(64),state:'pending',chain:'1',signer:address,nonce:0,tx_hash:txHash};
 const forbidden=()=>assert.fail('unexpected signing, preparation, or broadcast');
 const nativeWallet=Object.fromEntries(['prepareExecution','verifyPreparedExecution','verifyExecutionPolicy',
  'verifyDeploymentPolicy','verifyManualSignerBinding','signManualTransaction'].map(name=>[name,forbidden]));
 const transitions=[],records=[];
 let networks=0;
 const provider={broadcastTransaction:forbidden,getCode:forbidden,getNetwork(){
  ++networks;
  if(networks===1)who.sessionId='changed-after-network-read';
  if(networks===3&&change==='journal')row.nonce++;
  return {chainId:1};
 },getTransactionReceipt(){
  if(change==='pending'||change==='reorg'&&row.state==='confirmed'||change==='writer-receipt'&&records.length)return null;
  return {hash:txHash,blockHash,blockNumber:100,status:1};
 },getBlockNumber:()=>101,getBlock:()=>({hash:change==='writer-block'&&records.length?'0x'+'e'.repeat(64):blockHash})};
 const journal={reserve:forbidden,read(caller,request){
  assert.ok(Object.isFrozen(caller));
  assert.equal(caller.sessionId,'public-session');
  assert.equal(request,requestId);
  return row;
 },transition(caller,request,from,to,hash){
  assert.equal(caller.sessionId,'public-session');
  assert.equal(request,requestId);
  assert.equal(hash,txHash);
  assert.equal(row.state,from);
  row.state=to;
  transitions.push([from,to]);
 }};
 const executor=createNativeWalletExecutor({nativeHost:{},nativeWallet,provider,journal,clock:forbidden,
  recordVerifiedTransaction:async record=>{
   records.push(record);
   assert.ok(Object.isFrozen(record));
   assert.ok(Object.isFrozen(record.chainSettlement));
   if(change==='writer-journal')row.nonce++;
   if(change==='writer-error')throw Error('synthetic store error');
  },
  manifest:{accountId:who.accountId,ownerDeviceId:who.ownerDeviceId,chainId:1,delegatedSigner:address},
  signerConfiguration:{provider:'imortal-tee-hsm',purpose:'manual-wallet',
   keyRef:'projects/public-fixture/locations/public-region/keyRings/public-ring/cryptoKeys/public-key/cryptoKeyVersions/1',
   keyFingerprint:'a'.repeat(64),accountId:who.accountId,ownerDeviceId:who.ownerDeviceId,chainId:1,
   signerAddress:address}});
 return {executor,who,records,transitions};
}

test('native reconciliation publishes exactly one verified receipt under the original caller',async()=>{
 const {executor,who,records,transitions}=reconciliationFixture();
 const receipt=await executor.reconcile(who,requestId);
 assert.equal(receipt.status,'confirmed');
 assert.deepEqual(transitions,[['pending','confirmed']]);
 assert.equal(records.length,1);
 const [record]=records;
 assert.ok(Object.isFrozen(record.caller));
 assert.equal(record.caller.sessionId,'public-session');
 assert.equal(who.sessionId,'changed-after-network-read');
 assert.equal(record.requestId,requestId);
 assert.equal(record.reference,txHash);
 assert.equal(record.status,'confirmed');
 assert.deepEqual(record.chainSettlement,{chainId:'1',transactionHash:txHash,blockNumber:100,blockHash});
});

for(const [change,error] of [['journal','EXECUTION_RECEIPT_UNCERTAIN'],['reorg','EXECUTION_RECEIPT_REORG_REQUIRES_REVIEW']]){
 test(`native reconciliation withholds history record on late ${change} change`,async()=>{
  const {executor,who,records,transitions}=reconciliationFixture(change);
  await assert.rejects(executor.reconcile(who,requestId),{message:error});
  assert.deepEqual(transitions,[['pending','confirmed']]);
  assert.deepEqual(records,[]);
 });
}

test('native reconciliation returns an unconfirmed pending state without writing history',async()=>{
 const {executor,who,records,transitions}=reconciliationFixture('pending');
 assert.deepEqual(await executor.reconcile(who,requestId),{status:'pending',reference:txHash,confirmed:false});
 assert.deepEqual(transitions,[]);
 assert.deepEqual(records,[]);
});

for(const [change,error] of [
 ['writer-receipt','EXECUTION_RECEIPT_REORG_REQUIRES_REVIEW'],
 ['writer-block','EXECUTION_RECEIPT_REORG_REQUIRES_REVIEW'],
 ['writer-journal','EXECUTION_RECEIPT_UNCERTAIN'],
 ['writer-error','EXECUTION_RECEIPT_UNCERTAIN'],
]){
 test(`native reconciliation withholds a result after ${change} without retrying history or settlement`,async()=>{
  const {executor,who,records,transitions}=reconciliationFixture(change);
  await assert.rejects(executor.reconcile(who,requestId),{message:error});
  assert.deepEqual(transitions,[['pending','confirmed']]);
  assert.equal(records.length,1);
 });
}
