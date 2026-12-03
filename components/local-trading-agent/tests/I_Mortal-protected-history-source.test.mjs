import assert from 'node:assert/strict';
import test from 'node:test';
import {ProtectedTransactionHistorySource} from '../src/I_Mortal-protected-history-source.mjs';
import {captureTradingHistorySource} from '../src/I_Mortal-trading-service-options.mjs';
import {digest} from '../src/I_Mortal-public-canonical.mjs';

const caller={accountId:'account',ownerDeviceId:'device',agentId:'agent',sessionId:'session'};
const row=(id,status='confirmed',extra={})=>({
 id,type:'receive',status,network:'base',asset:'USDC',amount:'2',direction:'in',reference:'transfer-'+id,
 createdAt:1000,updatedAt:1000,origin:'external',mode:'live',amountFormat:'display',fees:[],...extra,
});
const rejected={message:'VERIFIED_TRANSACTION_SOURCE_REQUIRED'};

function fixture(transactions){
 const reads=[],challenges=[];
 const page={accountId:caller.accountId,ownerDeviceId:caller.ownerDeviceId,sessionId:caller.sessionId,
  page:1,hasMore:true,transactions};
 const authority={requireCurrent:()=>true};
 const index={readPage(owner,request){reads.push({owner,request});return page;}};
 const verifier={verifyBatch(challenge){
  challenges.push(challenge);
  return {challengeDigest:digest(challenge),verifiedRecordDigests:[challenge.claims[0].recordDigest]};
 }};
 return {page,reads,challenges,authority,index,verifier,read:(request={page:1})=>{
  const source=new ProtectedTransactionHistorySource(authority,index,verifier);
  return captureTradingHistorySource({transactionHistorySource:source}).read(caller,request);
 }};
}

test('history publishes recorded pending activity and only the verified terminal rows',async()=>{
 const incoming=row('incoming'),cex=row('order','confirmed',{type:'sell',direction:'exchange',venue:'kraken'});
 const f=fixture([incoming,cex,row('pending','pending'),row('no-ref','failed',{reference:null})]);
 const result=await f.read();
 assert.deepEqual(result,{accountId:'account',ownerDeviceId:'device',hasMore:true,transactions:[incoming,row('pending','pending')]});
 assert.deepEqual(f.reads,[{owner:caller,request:{page:1}}]);
 assert.equal(f.challenges[0].claims.length,2);
 assert.equal(f.challenges[0].claims[1].record.venue,'kraken');
 assert.equal(f.challenges[0].claims[0].recordDigest,digest(incoming));
 assert.throws(()=>{f.challenges[0].claims[0].record.amount='9';},TypeError);
});

test('receipt replies are bound to a new challenge and cannot be replayed',async()=>{
 const f=fixture([row('incoming')]);
 let old;
 f.verifier.verifyBatch=challenge=>old??=( {
  challengeDigest:digest(challenge),verifiedRecordDigests:[challenge.claims[0].recordDigest],
 });
 await f.read();
 await assert.rejects(f.read(),rejected);
});

test('foreign account, device, session or page is rejected before settlement lookup',async()=>{
 for(const [field,value] of [['accountId','other'],['ownerDeviceId','other'],['sessionId','old'],['page',2]]){
  const f=fixture([row('incoming')]);
  f.page[field]=value;
  await assert.rejects(f.read(),rejected);
  assert.equal(f.challenges.length,0);
 }
});

test('a duplicate row id denies the whole page before settlement lookup',async()=>{
 const f=fixture([row('same'),row('same','pending')]);
 await assert.rejects(f.read(),rejected);
 assert.equal(f.challenges.length,0);
});

test('foreign and duplicate evidence digests deny the page',async()=>{
 for(const digests of [['f'.repeat(64)],['same','same']]){
  const f=fixture([row('one'),row('two')]);
  f.verifier.verifyBatch=challenge=>({challengeDigest:digest(challenge),
   verifiedRecordDigests:digests[0]==='same'?Array(2).fill(challenge.claims[0].recordDigest):digests});
  await assert.rejects(f.read(),rejected);
 }
});

test('session revoked during settlement prevents any history from being returned',async()=>{
 const f=fixture([row('incoming'),row('pending','pending')]);
 let current=true;
 f.authority.requireCurrent=()=>current;
 f.verifier.verifyBatch=async challenge=>{
  current=false;
  return {challengeDigest:digest(challenge),verifiedRecordDigests:[challenge.claims[0].recordDigest]};
 };
 await assert.rejects(f.read(),rejected);
});

test('replacement verifier is rejected without invoking the replacement',async()=>{
 const f=fixture([row('incoming')]);
 let invoked=false;
 const read=f.index.readPage;
 f.index.readPage=function(...args){
  f.verifier.verifyBatch=()=>{invoked=true;};
  return read.call(this,...args);
 };
 await assert.rejects(f.read(),rejected);
 assert.equal(invoked,false);
});

test('malformed page requests cannot invoke authorization or storage',async()=>{
 const f=fixture([row('incoming')]);
 let invoked=false;
 f.authority.requireCurrent=()=>{invoked=true;return true;};
 for(const bad of [{page:0},{page:1,accountId:'account'},Object.defineProperty({},'page',{get(){invoked=true;return 1;}})])
  await assert.rejects(f.read(bad),rejected);
 assert.equal(invoked,false);
});
