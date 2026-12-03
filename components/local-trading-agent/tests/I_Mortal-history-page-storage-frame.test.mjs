import assert from 'node:assert/strict';
import test from 'node:test';
import {canonical,digest} from '../src/I_Mortal-public-canonical.mjs';
import {transactionRecord} from '../src/I_Mortal-transaction-record.mjs';
import {frameHistoryPage,restoreHistoryPage} from '../src/I_Mortal-history-page-storage-frame.mjs';

const denied={message:'PROTECTED_HISTORY_STORAGE_FRAME_INVALID'};
const pageOf=(transactions)=>({accountId:'account',ownerDeviceId:'device',sessionId:'session',page:1,hasMore:false,transactions});
const rowOf=id=>transactionRecord({id,type:'receive',status:'pending',network:'base',asset:'USDC',amount:'2',
 direction:'in',reference:null,createdAt:1000,updatedAt:1000,origin:'external',mode:'live',amountFormat:'display',fees:[]});
const pageDigest=(page,revision)=>digest({protocol:'imortal-protected-history-page-v1',revision,page});
const largePage=()=>pageOf(Array.from({length:50},(_,index)=>transactionRecord({...rowOf('entry-'+index),
 reference:'ref-'+'.'.repeat(240),from:'source-'+'.'.repeat(235),to:'destination-'+'.'.repeat(230),
 fees:Array.from({length:7},()=>({kind:'network',asset:'ETH',network:'base',status:'estimated',
 amount:'0.001',reference:'fixture-'+'.'.repeat(195)}))})));

test('a full valid page exceeding one record fits only bounded ciphertext inputs',()=>{
 const page=largePage(),expected=pageDigest(page,7),frame=frameHistoryPage(page,7);
 assert.ok(Buffer.byteLength(canonical(page))>65536);
 assert.ok(frame.chunks.length>1&&frame.chunks.length<=8);
 for(const chunk of frame.chunks)assert.ok(Buffer.byteLength(canonical(chunk))<65536);
 assert.ok(Buffer.byteLength(canonical(frame.manifest))<65536);
 assert.equal(frame.manifest.pageDigest,expected);
 assert.equal(canonical(restoreHistoryPage(structuredClone(frame),7,expected)),canonical(page));
});

test('Unicode bytes preserve the exact reader digest independently of JSON storage ordering',()=>{
 const page=pageOf([{...rowOf('wallet-閉'),from:'café and 🌐'}]),expected=pageDigest(page,1);
 const frame=JSON.parse(JSON.stringify(frameHistoryPage(page,1)));
 assert.equal(canonical(restoreHistoryPage(frame,1,expected)),canonical(page));
 assert.ok(canonical(page).includes('🌐'));
});

test('missing, duplicate, reordered and changed chunks are denied',()=>{
 const page=largePage(),frame=frameHistoryPage(page,5),expected=pageDigest(page,5);
 const cases=[frame.chunks.slice(1),[frame.chunks[1],frame.chunks[0],...frame.chunks.slice(2)],
  [frame.chunks[0],frame.chunks[0],...frame.chunks.slice(2)],
  [{...frame.chunks[0],data:(frame.chunks[0].data[0]==='A'?'B':'A')+frame.chunks[0].data.slice(1)},...frame.chunks.slice(1)],
  [{...frame.chunks[0],data:' '+frame.chunks[0].data.slice(1)},...frame.chunks.slice(1)]];
 for(const chunks of cases)assert.throws(()=>restoreHistoryPage({manifest:frame.manifest,chunks},5,expected),denied);
});

test('a self-consistent replacement frame cannot satisfy the independent page digest',()=>{
 const page=pageOf([rowOf('one')]),expected=pageDigest(page,2),frame=frameHistoryPage(page,2);
 const other=frameHistoryPage(pageOf([rowOf('other')]),2);
 assert.throws(()=>restoreHistoryPage(frame,1,expected),denied);
 assert.throws(()=>restoreHistoryPage(other,2,expected),denied);
 assert.throws(()=>restoreHistoryPage({...other,manifest:{...other.manifest,pageDigest:expected}},2,expected),denied);
 assert.throws(()=>restoreHistoryPage({...frame,manifest:{...frame.manifest,byteLength:262145}},2,expected),denied);
});

test('accessor and proxy properties never run on storage input',()=>{
 const page=pageOf([rowOf('one')]),frame=frameHistoryPage(page,1),expected=pageDigest(page,1);
 let hooks=0;
 const getter={index:0,get data(){hooks++;return frame.chunks[0].data;}};
 const handler={getOwnPropertyDescriptor(){hooks++;throw Error('unexpected');},ownKeys(){hooks++;throw Error('unexpected');}};
 for(const input of [{manifest:frame.manifest,chunks:[getter]},new Proxy(frame,handler),
  {...frame,chunks:new Proxy(frame.chunks,handler)},{...frame,chunks:[new Proxy(frame.chunks[0],handler)]}]){
  assert.throws(()=>restoreHistoryPage(input,1,expected),denied);
 }
 assert.equal(hooks,0);
});
