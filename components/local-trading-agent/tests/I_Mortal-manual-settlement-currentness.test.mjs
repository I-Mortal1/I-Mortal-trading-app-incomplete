import assert from 'node:assert/strict';
import test from 'node:test';
import {EvmWalletBroadcaster} from '../src/evm-wallet-broadcast.mjs';
import {snapshotManualSignedJournal} from '../src/I_Mortal-reconciliation-reply.mjs';

const caller = {accountId: 'account', ownerDeviceId: 'device', sessionId: 'session'};
const requestId = 'request';
const signer = '0x' + '1'.repeat(40);
const hash = '0x' + 'a'.repeat(64);
const blockHash = '0x' + 'b'.repeat(64);
const never = () => assert.fail('No submission or signing permitted');

function fixture(state, evidence, change = () => {}) {
 const row = {request_id: requestId, account: caller.accountId, device: caller.ownerDeviceId,
  session: caller.sessionId, plan_digest: 'd'.repeat(64), state, chain: '1', signer, nonce: 0, tx_hash: hash};
 const journal = {read: () => row, reserve: never, transition: never};
 const provider = {
   broadcastTransaction: never,
   getCode: never,
   getNetwork: () => ({chainId: 1}),
   getTransactionReceipt: () => evidence === 'missing' ? null :
    {hash, blockHash, blockNumber: 100, status: state === 'failed' ? 0 : 1},
   getBlockNumber: () => evidence === 'shallow' ? 100 : 101,
   getBlock: () => ({hash: evidence === 'orphaned' ? '0x' + 'c'.repeat(64) : blockHash}),
 };
 change({journal,provider,row});
 const broadcaster = new EvmWalletBroadcaster({
  journal,
  provider,
  manifest: {chainId: 1, delegatedSigner: signer},
  nativeHost: {liveExecutionEnabled: false},
  nativeWallet: {verifyExecutionPolicy: never},
 });
 return {row, reconcile: (who=caller) => broadcaster.reconcile({caller:who, requestId})};
}

for (const state of ['confirmed', 'failed']) {
 for (const evidence of ['missing', 'orphaned', 'shallow']) {
  test(`previously ${state} execution requires review after ${evidence} evidence`, async () => {
   const {row, reconcile} = fixture(state, evidence);
   await assert.rejects(reconcile(), {message: 'EXECUTION_RECEIPT_REORG_REQUIRES_REVIEW'});
   assert.equal(row.state, state);
  });
 }
 test(`current canonical evidence preserves verified ${state} result`, async () => {
  const {reconcile} = fixture(state, 'canonical');
  assert.deepEqual(await reconcile(), {status: state, reference: hash, confirmed: state === 'confirmed', blockNumber: 100,
   chainSettlement:{chainId:'1',transactionHash:hash,blockNumber:100,blockHash}});
 });
}

test('missing receipt leaves pending execution unconfirmed', async () => {
 const {reconcile} = fixture('pending', 'missing');
 assert.deepEqual(await reconcile(), {status: 'pending', reference: hash, confirmed: false});
});

test('network change during the initial receipt read prevents settlement write', async () => {
 let reads=0;
 const {row,reconcile}=fixture('pending','canonical',({provider})=>{
  provider.getNetwork=()=>({chainId:++reads===1?1:2});
 });
 assert.deepEqual(await reconcile(),{status:'pending',reference:hash,confirmed:false});
 assert.equal(row.state,'pending');
});

for(const altered of ['receipt','head','block','network']){
 test(`late ${altered} change withholds the persisted settlement`,async()=>{
  let transitions=0;
  const {row,reconcile}=fixture('pending','canonical',({provider,journal,row})=>{
   journal.transition=()=>{transitions++;row.state='confirmed';};
   const method={receipt:'getTransactionReceipt',head:'getBlockNumber',block:'getBlock',network:'getNetwork'}[altered];
   const initial=provider[method];
   const replacement={receipt:null,head:100,block:{hash:'0x'+'c'.repeat(64)},network:{chainId:2}}[altered];
   provider[method]=()=>row.state==='confirmed'?replacement:initial();
  });
  await assert.rejects(reconcile(),{message:'EXECUTION_RECEIPT_REORG_REQUIRES_REVIEW'});
  assert.equal(row.state,'confirmed');
  assert.equal(transitions,1);
 });
}

test('a different plan snapshot before settlement prevents every write',async()=>{
 const {reconcile}=fixture('pending','canonical',({row,provider})=>{
  provider.getBlock=()=>{
   row.plan_digest='e'.repeat(64);
   return {hash:blockHash};
  };
 });
 await assert.rejects(reconcile(),{message:'EXECUTION_RECEIPT_UNCERTAIN'});
});

test('a late journal change withholds an otherwise canonical receipt',async()=>{
 let networks=0,transitions=0;
 const {reconcile}=fixture('pending','canonical',({row,provider,journal})=>{
  provider.getNetwork=()=>{
   if(++networks===3)row.nonce++;
   return {chainId:1};
  };
  journal.transition=()=>{transitions++;row.state='confirmed';};
 });
 await assert.rejects(reconcile(),{message:'EXECUTION_RECEIPT_UNCERTAIN'});
 assert.equal(transitions,1);
});

test('an ignored intermediate journal write prevents the terminal transition',async()=>{
 const transitions=[];
 const {reconcile}=fixture('broadcasting','canonical',({journal})=>{
  journal.transition=(_caller,_request,from,to)=>{transitions.push([from,to]);};
 });
 await assert.rejects(reconcile(),{message:'EXECUTION_RECEIPT_UNCERTAIN'});
 assert.deepEqual(transitions,[['broadcasting','uncertain']]);
});

test('reconciliation keeps one immutable caller snapshot through provider reads',async()=>{
 const who={...caller};
 const {reconcile}=fixture('confirmed','canonical',({row,provider,journal})=>{
  journal.read=scope=>{
   assert.ok(Object.isFrozen(scope));
   assert.equal(scope.sessionId,'session');
   return row;
  };
  provider.getNetwork=()=>{who.sessionId='changed';return {chainId:1};};
 });
 assert.equal((await reconcile(who)).status,'confirmed');
 assert.equal(who.sessionId,'changed');
});

test('signed journal snapshot is detached and denies accessors and other states', () => {
 const {row} = fixture('signed');
 const signed = snapshotManualSignedJournal(row);
 row.state = 'broadcasting';
 assert.equal(signed.state, 'signed');
 assert.throws(() => snapshotManualSignedJournal(row), {message: 'UNVERIFIED_EXECUTION_RECEIPT'});
 Object.defineProperty(row, 'tx_hash', {get: never});
 assert.throws(() => snapshotManualSignedJournal(row), {message: 'UNVERIFIED_EXECUTION_RECEIPT'});
});
