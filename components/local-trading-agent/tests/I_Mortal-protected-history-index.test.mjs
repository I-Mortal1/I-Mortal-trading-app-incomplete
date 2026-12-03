import assert from 'node:assert/strict';
import test from 'node:test';
import {digest} from '../src/I_Mortal-public-canonical.mjs';
import {ProtectedTransactionHistoryIndex} from '../src/I_Mortal-protected-history-index.mjs';
import {ProtectedTransactionHistorySource} from '../src/I_Mortal-protected-history-source.mjs';

const caller={accountId:'account',ownerDeviceId:'device',agentId:'agent',sessionId:'session'};
const scope={accountId:caller.accountId,ownerDeviceId:caller.ownerDeviceId,sessionId:caller.sessionId};
const row=(id,status='pending')=>({
 id,type:'receive',status,network:'base',asset:'USDC',amount:'2',direction:'in',reference:'transfer-'+id,
 createdAt:1000,updatedAt:1000,origin:'external',mode:'live',amountFormat:'display',fees:[],
});
const denied={message:'PROTECTED_HISTORY_INDEX_REQUIRED'};

function fixture(transactions=[row('one')],{page=2,hasMore=false}={}){
 const pageData={...scope,page,hasMore,transactions};
 const reference={...scope,page,revision:7,checkpointDigest:'a'.repeat(64),
  pageDigest:digest({protocol:'imortal-protected-history-page-v1',revision:7,page:pageData})};
 let reads=0;
 const checkpoints={readCurrent:()=>reference};
 const records={readPage(owner,query,checkpoint){
  reads++;
  assert.deepEqual(owner,caller);
  assert.deepEqual(query,{page});
  assert.equal(checkpoint.revision,7);
  return pageData;
 }};
 return {pageData,reference,checkpoints,records,reads:()=>reads,
  index:()=>new ProtectedTransactionHistoryIndex(checkpoints,records)};
}

test('a bound second page reaches the verified history producer',async()=>{
 const f=fixture([row('live','confirmed'),row('pending')]);
 const authority={requireCurrent:()=>true};
 const verifier={verifyBatch(challenge){
  assert.equal(challenge.page,2);
  assert.equal(challenge.claims.length,1);
  return {challengeDigest:digest(challenge),verifiedRecordDigests:[challenge.claims[0].recordDigest]};
 }};
 const source=new ProtectedTransactionHistorySource(authority,f.index(),verifier);
 const page=await source.readVerified(caller,{page:2});
 assert.deepEqual(page.transactions,f.pageData.transactions);
 assert.equal(page.hasMore,false);
 assert.equal(f.reads(),1);
});

test('foreign or malformed checkpoint denies before protected storage access',async()=>{
 for(const [field,value] of [['accountId','other'],['ownerDeviceId','other'],['sessionId','old'],['page',1],
  ['revision',0],['checkpointDigest','bad'],['pageDigest','bad']]){
  const f=fixture();
  f.reference[field]=value;
  await assert.rejects(f.index().readPage(caller,{page:2}),denied);
  assert.equal(f.reads(),0);
 }
});

test('a stored page with changed account, amount, or transaction order is withheld',async()=>{
 for(const change of [page=>{page.accountId='other';},page=>{page.transactions[0].amount='200';},
  page=>{page.transactions.reverse();}]){
  const f=fixture([row('one'),row('two')]);
  change(f.pageData);
  await assert.rejects(f.index().readPage(caller,{page:2}),denied);
 }
});

test('revision advance, checkpoint replacement, or page digest drift during read denies',async()=>{
 for(const [field,value] of [['revision',8],['checkpointDigest','b'.repeat(64)],['pageDigest','c'.repeat(64)]]){
  const f=fixture();
  let calls=0;
  f.checkpoints.readCurrent=()=>++calls===1?f.reference:{...f.reference,[field]:value};
  await assert.rejects(f.index().readPage(caller,{page:2}),denied);
  assert.equal(calls,2);
 }
});

test('the checkpoint read is repeated before returning an empty last page',async()=>{
 const f=fixture([]);
 let calls=0;
 f.checkpoints.readCurrent=()=>{calls++;return f.reference;};
 const page=await f.index().readPage(caller,{page:2});
 assert.deepEqual(page.transactions,[]);
 assert.equal(page.hasMore,false);
 assert.equal(calls,2);
});

test('pagination requires a full nonterminal page and never exceeds the last supported page',async()=>{
 const fifty=Array.from({length:50},(_,index)=>row(String(index)));
 const full=fixture(fifty,{hasMore:true});
 assert.equal((await full.index().readPage(caller,{page:2})).transactions.length,50);
 for(const [rows,options] of [[[row('one')],{hasMore:true}],
  [[...fifty,row('extra')],{}],[fifty,{page:1000,hasMore:true}]]){
  const f=fixture(rows,options);
  await assert.rejects(f.index().readPage(caller,{page:options.page??2}),denied);
 }
});

test('a duplicate logical row is denied even if the checkpoint binds it',async()=>{
 const f=fixture([row('same'),row('same','confirmed')]);
 await assert.rejects(f.index().readPage(caller,{page:2}),denied);
});

test('a replacement record reader is never invoked',async()=>{
 const f=fixture();
 let invoked=false;
 f.checkpoints.readCurrent=()=>{
  f.records.readPage=()=>{invoked=true;};
  return f.reference;
 };
 await assert.rejects(f.index().readPage(caller,{page:2}),denied);
 assert.equal(invoked,false);
});
