import assert from 'node:assert/strict';
import test from 'node:test';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {canonical,digest} from '../src/I_Mortal-public-canonical.mjs';
import {ProtectedHistoryStorageAdapter} from '../src/I_Mortal-history-page-storage-adapter.mjs';
import {ProtectedTransactionHistoryIndex} from '../src/I_Mortal-protected-history-index.mjs';
import {ProtectedTransactionHistoryPublisher} from '../src/I_Mortal-protected-history-publisher.mjs';

const caller={accountId:'account',ownerDeviceId:'device',agentId:'agent',sessionId:'session'};
const denied={message:'PROTECTED_HISTORY_PUBLICATION_DENIED_OR_UNCERTAIN'};
const row=(id)=>({id,type:'receive',status:'pending',network:'base',asset:'USDC',amount:'2',direction:'in',
 reference:'ref-'+'.'.repeat(240),from:'source-'+'.'.repeat(235),to:'destination-'+'.'.repeat(230),
 createdAt:1000,updatedAt:1000,origin:'external',mode:'live',amountFormat:'display',
 fees:Array.from({length:7},()=>({kind:'network',asset:'ETH',network:'base',status:'estimated',
 amount:'0.001',reference:'fixture-'+'.'.repeat(195)}))});
const draft=(prefix='first',count=50)=>({page:1,hasMore:false,transactions:Array.from({length:count},(_,i)=>row(prefix+'-'+i))});

function fixture(t){
 const directory=mkdtempSync('/tmp/imortal-history-adapter-');
 let data, witness, writes=0, commits=0;
 function reopen(){
  data?.close();witness?.close();
  data=new DatabaseSync(join(directory,'chunks.sqlite'));
  witness=new DatabaseSync(join(directory,'manifest.sqlite'));
  data.exec('PRAGMA synchronous=FULL;CREATE TABLE IF NOT EXISTS chunks(ref TEXT PRIMARY KEY, payload TEXT NOT NULL)');
  witness.exec('PRAGMA synchronous=FULL;CREATE TABLE IF NOT EXISTS manifests(scope TEXT PRIMARY KEY, payload TEXT NOT NULL)');
 }
 reopen();
 t.after(()=>{try{data.close();}finally{try{witness.close();}finally{rmSync(directory,{recursive:true});}}});
 const hooks={};
 const authority={requireCurrent:(...args)=>hooks.authorize?.(...args)??true};
 const chunks={
  putImmutable(_owner,_scope,ref,chunk){
   writes++;
   if(hooks.beforePut?.(chunk)===false)return false;
   const payload=canonical(chunk);
   data.prepare('INSERT OR IGNORE INTO chunks VALUES(?,?)').run(ref,payload);
   return data.prepare('SELECT payload FROM chunks WHERE ref=?').get(ref)?.payload===payload;
  },
  read(_owner,_scope,ref){
   const value=JSON.parse(data.prepare('SELECT payload FROM chunks WHERE ref=?').get(ref)?.payload??'null');
   return hooks.readChunk?hooks.readChunk(value):value;
  }
 };
 const manifests={
  readCurrent(_owner,scope){
   return JSON.parse(witness.prepare('SELECT payload FROM manifests WHERE scope=?').get(canonical(scope))?.payload??'null');
  },
  compareAndPublish(owner,scope,expected,manifest){
   commits++;
   const current=manifests.readCurrent(owner,scope);
   if(canonical(current?.checkpoint??null)!==canonical(expected))return null;
   const {revision,pageDigest}=manifest;
   const checkpointDigest=digest({scope,manifest,previous:expected});
   const checkpoint={...scope,revision,pageDigest,checkpointDigest};
   const next=canonical({checkpoint,manifest});
   const result=current===null
    ?witness.prepare('INSERT OR IGNORE INTO manifests VALUES(?,?)').run(canonical(scope),next)
    :witness.prepare('UPDATE manifests SET payload=? WHERE scope=? AND payload=?')
     .run(next,canonical(scope),canonical(current));
   if(result.changes!==1)return null;
   if(hooks.loseAck)return null;
   return {revision,pageDigest,checkpointDigest};
  }
 };
 const ports=()=>new ProtectedHistoryStorageAdapter({authority,chunks,manifests}).ports();
 const writer=()=>new ProtectedTransactionHistoryPublisher({authority:{requireCurrent:()=>true},...ports()});
 const reader=()=>{const {checkpoints,records}=ports();return new ProtectedTransactionHistoryIndex(checkpoints,records);};
 return {hooks,writer,reader,ports,reopen,writes:()=>writes,commits:()=>commits};
}

test('the publisher writes and restores a full bounded page after closing both stores',async t=>{
 const f=fixture(t), page=draft();
 const receipt=await f.writer().publish(caller,page);
 assert.equal(receipt.revision,1);
 assert.ok(f.writes()>1);
 assert.equal(f.commits(),1);
 f.reopen();
 const restored=await f.reader().readPage(caller,{page:1});
 assert.deepEqual(restored.transactions,page.transactions);
 await assert.rejects(f.reader().readPage({...caller,sessionId:'another'},{page:1}));
});

test('partial staging keeps the prior manifest visible after reopen',async t=>{
 const f=fixture(t), first=draft('old',1);
 await f.writer().publish(caller,first);
 f.hooks.beforePut=chunk=>chunk.index===0;
 await assert.rejects(f.writer().publish(caller,draft('partial')),denied);
 assert.equal(f.commits(),1);
 f.reopen();
 assert.deepEqual((await f.reader().readPage(caller,{page:1})).transactions,first.transactions);
});

test('a chunk changed before readback prevents manifest publication',async t=>{
 const f=fixture(t);
 f.hooks.readChunk=value=>value?.index===1?{...value,data:'!'+value.data.slice(1)}:value;
 await assert.rejects(f.writer().publish(caller,draft()),denied);
 assert.equal(f.commits(),0);
 assert.equal(await f.ports().checkpoints.readCurrent(caller,{page:1}),null);
});

test('concurrent writers cannot make a losing staged revision visible',async t=>{
 const f=fixture(t), pages=[draft('one',2),draft('two',2)];
 const results=await Promise.allSettled(pages.map(page=>f.writer().publish(caller,page)));
 assert.equal(results.filter(result=>result.status==='fulfilled').length,1);
 const selected=pages[results.findIndex(result=>result.status==='fulfilled')];
 f.reopen();
 assert.deepEqual((await f.reader().readPage(caller,{page:1})).transactions,selected.transactions);
});

test('lost manifest acknowledgement is uncertain without retry',async t=>{
 const f=fixture(t), page=draft('lost',1);
 f.hooks.loseAck=true;
 await assert.rejects(f.writer().publish(caller,page),denied);
 assert.equal(f.commits(),1);
 f.reopen();
 assert.deepEqual((await f.reader().readPage(caller,{page:1})).transactions,page.transactions);
});

test('revocation during staging denies before the manifest commit',async t=>{
 const f=fixture(t);
 let current=true;
 f.hooks.authorize=(_owner,action)=>action!=='publish'||current;
 f.hooks.beforePut=()=>{current=false;};
 await assert.rejects(f.writer().publish(caller,draft()),denied);
 assert.equal(f.writes(),1);
 assert.equal(f.commits(),0);
});
