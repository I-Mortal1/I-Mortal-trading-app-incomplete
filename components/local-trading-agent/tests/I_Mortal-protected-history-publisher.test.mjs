import assert from 'node:assert/strict';
import test from 'node:test';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {canonical,digest} from '../src/I_Mortal-public-canonical.mjs';
import {ProtectedTransactionHistoryIndex} from '../src/I_Mortal-protected-history-index.mjs';
import {ProtectedTransactionHistoryPublisher} from '../src/I_Mortal-protected-history-publisher.mjs';

const caller={accountId:'account',ownerDeviceId:'device',agentId:'agent',sessionId:'session'};
const draft={page:1,hasMore:false,transactions:[{id:'one',type:'receive',status:'pending',network:'base',
 asset:'USDC',amount:'2',direction:'in',reference:null,createdAt:1000,updatedAt:1000,
 origin:'external',mode:'live',amountFormat:'display',fees:[]}]};
const denied={message:'PROTECTED_HISTORY_PUBLICATION_DENIED_OR_UNCERTAIN'};

function fixture(t){
 const directory=mkdtempSync('/tmp/imortal-history-publication-'),path=join(directory,'history.sqlite');
 let db, calls=0;
 function reopen(){
  db?.close();
  db=new DatabaseSync(path);
  db.exec('CREATE TABLE IF NOT EXISTS page(slot TEXT PRIMARY KEY, checkpoint TEXT NOT NULL, payload TEXT NOT NULL)');
 }
 reopen();
 t.after(()=>{try{db.close();}finally{rmSync(directory,{recursive:true});}});
 const slot=(owner,page)=>canonical([owner.accountId,owner.ownerDeviceId,owner.sessionId,page]);
 const row=(owner,query)=>db.prepare('SELECT checkpoint,payload FROM page WHERE slot=?').get(slot(owner,query.page));
 const authority={requireCurrent:()=>true};
 const checkpoints={readCurrent(owner,query){return JSON.parse(row(owner,query)?.checkpoint??'null');}};
 const records={readPage(owner,query){return JSON.parse(row(owner,query)?.payload??'null');}};
 const commit={compareAndPublish(owner,intent){
  calls++;
  assert.equal(Object.isFrozen(intent),true);
  assert.equal(Object.isFrozen(intent.page.transactions[0]),true);
  const {revision,pageDigest,page}=intent;
  const checkpointDigest=digest({pageDigest,revision,previous:intent.previous?.checkpointDigest??null});
  const checkpoint={accountId:page.accountId,ownerDeviceId:page.ownerDeviceId,sessionId:page.sessionId,
   page:page.page,revision,pageDigest,checkpointDigest};
  const key=slot(owner,page.page), next=canonical(checkpoint), payload=canonical(page);
  const result=intent.previous===null
   ?db.prepare('INSERT OR IGNORE INTO page VALUES (?, ?, ?)').run(key,next,payload)
   :db.prepare('UPDATE page SET checkpoint=?,payload=? WHERE slot=? AND checkpoint=?')
     .run(next,payload,key,canonical(intent.previous));
  if(result.changes!==1)return null;
  return {checkpointDigest,pageDigest,revision};
 }};
 return {authority,checkpoints,records,commit,reopen,calls:()=>calls,
  publisher:()=>new ProtectedTransactionHistoryPublisher({authority,checkpoints,records,commit}),
  reader:()=>new ProtectedTransactionHistoryIndex(checkpoints,records)};
}

test('published revisions are read back via the protected index after closing and reopening SQLite',async t=>{
 const f=fixture(t);
 const first=await f.publisher().publish(caller,draft);
 assert.equal(first.revision,1);
 f.reopen();
 assert.deepEqual((await f.reader().readPage(caller,{page:1})).transactions,draft.transactions);
 await assert.rejects(f.reader().readPage({...caller,sessionId:'other-session'},{page:1}));
 const second=await f.publisher().publish(caller,{...draft,transactions:[]});
 assert.equal(second.revision,2);
 assert.notEqual(second.checkpointDigest,first.checkpointDigest);
 f.reopen();
 assert.deepEqual((await f.reader().readPage(caller,{page:1})).transactions,[]);
});

test('invalid pagination, duplicate rows and active input deny before authority or persistence',async t=>{
 const f=fixture(t);
 let effects=0;
 f.authority.requireCurrent=()=>{effects++;return true;};
 const gate=f.publisher();
 const getter={...draft};Object.defineProperty(getter,'transactions',{get(){effects++;return [];}});
 for(const input of [{...draft,page:1001},{...draft,hasMore:true},{...draft,transactions:[draft.transactions[0],draft.transactions[0]]},getter])
  await assert.rejects(gate.publish(caller,input),denied);
 assert.equal(effects,0);
 assert.equal(f.calls(),0);
});

test('a concurrent publisher cannot replace a revision it did not read',async t=>{
 const f=fixture(t), first=f.publisher(), second=f.publisher();
 const all=await Promise.allSettled([first.publish(caller,draft),second.publish(caller,draft)]);
 assert.equal(all.filter(item=>item.status==='fulfilled').length,1);
 assert.equal(all.find(item=>item.status==='rejected').reason.message,denied.message);
 assert.equal((await f.checkpoints.readCurrent(caller,{page:1})).revision,1);
 assert.equal(f.calls(),2);
});

test('an acknowledged but altered page remains uncertain',async t=>{
 const f=fixture(t), read=f.records.readPage;
 f.records.readPage=(...args)=>{const page=read(...args);page.transactions[0].amount='3';return page;};
 await assert.rejects(f.publisher().publish(caller,draft),denied);
 assert.equal(f.calls(),1);
});

test('late revocation denies receipt release and does not retry the committed operation',async t=>{
 const f=fixture(t), read=f.records.readPage;
 let current=true;
 f.authority.requireCurrent=()=>current;
 f.records.readPage=(...args)=>{current=false;return read(...args);};
 await assert.rejects(f.publisher().publish(caller,draft),denied);
 assert.equal((await f.checkpoints.readCurrent(caller,{page:1})).revision,1);
 assert.equal(f.calls(),1);
});

test('checkpoint method drift denies before the commit port is reached',async t=>{
 const f=fixture(t);
 const read=f.checkpoints.readCurrent;
 f.checkpoints.readCurrent=(...args)=>{
  f.checkpoints.readCurrent=()=>assert.fail('replacement method invoked');
  return read(...args);
 };
 await assert.rejects(f.publisher().publish(caller,draft),denied);
 assert.equal(f.calls(),0);
});
