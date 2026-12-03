import test from 'node:test';import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {join} from 'node:path';import {tmpdir} from 'node:os';
import {rmSync,chmodSync,readFileSync,symlinkSync,existsSync} from 'node:fs';
import {mkdtempSync,windowsFixture} from './private-temp.mjs';
import {ModelCompletionLedger} from '../src/model-completion-ledger.mjs';
import {DatabaseSync} from 'node:sqlite';
const denied=/^Error: MODEL_COMPLETION_RESERVATION_REQUIRED$/;
const request=(extra={})=>({accountId:'synthetic-account',requestId:randomUUID(),requestDigest:'a'.repeat(64),now:86400000,maxRequestsPerDay:3,maxCostMicrousd:10,dailyCostLimitMicrousd:30,maxConcurrentRequests:1,...extra});
function fixture(t){const root=mkdtempSync(join(tmpdir(),'imortal-model-ledger-')),path=join(root,'ledger.db'),key=randomBytes(32),stores=[];const open=(storageKey=key)=>{const store=new ModelCompletionLedger({path,storageKey});stores.push(store);return store;};t.after(()=>{for(const store of stores)store.close();key.fill(0);rmSync(root,{recursive:true,force:true});});return {root,path,key,open};}

test('orphan sidecar links deny before ledger creation',t=>{
 const f=fixture(t),target=join(f.root,'absent-public-target');
 for(const suffix of ['-wal','-shm','-journal']){
  // Windows directory junctions exercise reparse-point denial without requiring
  // file symlink privileges. Both platforms use an absent target.
  symlinkSync(target,f.path+suffix,process.platform==='win32'?'junction':'file');
  assert.throws(()=>f.open(),denied);
  assert.equal(existsSync(f.path),false);assert.equal(existsSync(target),false);rmSync(f.path+suffix);
 }
});

test('durable replay denial survives close and reopen even on a later day',t=>{const f=fixture(t),first=f.open(),r=request(),token=first.reserve(r);first.finish(token,'completed');first.close();assert.throws(()=>f.open().reserve({...r,now:r.now+86400000}),denied);});
test('different connections atomically share active account reservations',t=>{const f=fixture(t),one=f.open(),two=f.open(),r=request(),token=one.reserve(r);assert.throws(()=>two.reserve(request()),denied);one.finish(token,'completed');assert.ok(two.reserve(request()).id);});
test('completed requests still consume daily count and conservative cost',t=>{const f=fixture(t),store=f.open();for(let i=0;i<3;i++)store.finish(store.reserve(request()),'completed');assert.throws(()=>store.reserve(request()),denied);assert.ok(store.reserve(request({now:2*86400000})).id);});
test('cost budget cannot be bypassed with fresh request identifiers',t=>{const store=fixture(t).open();store.finish(store.reserve(request({maxCostMicrousd:20})),'completed');assert.throws(()=>store.reserve(request({maxCostMicrousd:20})),denied);});
test('uncertain requests retain concurrency and replay reservations after restart',t=>{const f=fixture(t),store=f.open(),r=request();store.finish(store.reserve(r),'uncertain');store.close();const next=f.open();assert.throws(()=>next.reserve(r),denied);assert.throws(()=>next.reserve(request()),denied);});
test('cross-account budgets and identifiers do not collide',t=>{const store=fixture(t).open(),r=request();store.reserve(r);assert.ok(store.reserve({...r,accountId:'second-account'}).id);});
test('ledger key mismatch rejects reopening without accepting stored state',t=>{const f=fixture(t),store=f.open();store.reserve(request());store.close();const wrong=randomBytes(32);try{assert.throws(()=>f.open(wrong),denied);}finally{wrong.fill(0);}assert.throws(()=>f.open().reserve(request()),denied);});
test('invalid quota types zero bounds and excessive policy values deny',t=>{const store=fixture(t).open();for(const fields of [{maxCostMicrousd:0},{maxRequestsPerDay:0},{maxConcurrentRequests:33},{dailyCostLimitMicrousd:true},{now:-1},{requestId:'-'.repeat(36)},{requestDigest:'bad'}])assert.throws(()=>store.reserve(request(fields)),denied);});
test('wrong reservation digest and repeated terminal transition deny',t=>{const store=fixture(t).open(),token=store.reserve(request());assert.throws(()=>store.finish({...token,digest:'b'.repeat(64)},'completed'),denied);store.finish(token,'completed');assert.throws(()=>store.finish(token,'completed'),denied);});
test('clock rollback cannot reopen an older daily allowance',t=>{const store=fixture(t).open();store.finish(store.reserve(request({now:3*86400000})),'completed');assert.throws(()=>store.reserve(request({now:2*86400000})),denied);});
test('shared database permissions deny without silent repair',t=>{const f=fixture(t),store=f.open();store.close();if(process.platform==='win32')windowsFixture('share-read',f.path);else chmodSync(f.path,0o644);assert.throws(()=>f.open(),denied);});
test('persistent files contain neither raw account identifiers nor request digests',t=>{const f=fixture(t),store=f.open(),r=request();store.finish(store.reserve(r),'completed');store.close();const text=readFileSync(f.path).toString('latin1');assert.ok(!text.includes(r.accountId));assert.ok(!text.includes(r.requestDigest));assert.ok(!text.includes(r.requestId));});
test('malformed persisted day and quota counter types fail closed',t=>{
 for(const statement of ["UPDATE model_meta SET value='not-a-day' WHERE name='latest-day'","UPDATE model_days SET requests='not-a-counter'"]){
  const f=fixture(t),store=f.open();store.finish(store.reserve(request()),'completed');
  const db=new DatabaseSync(f.path);try{db.exec(statement);}finally{db.close();}
  assert.throws(()=>store.reserve(request()),denied);
 }
});
