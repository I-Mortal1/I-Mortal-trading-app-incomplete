import assert from 'node:assert/strict';
import test from 'node:test';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {canonical,digest} from '../src/I_Mortal-public-canonical.mjs';
import {createNativeWalletExecutor} from '../src/native-wallet-executor.mjs';
import {ProtectedManualSettlementTargetResolver} from '../src/I_Mortal-manual-settlement-target.mjs';
import {ProtectedManualSettlementHistoryWriter} from '../src/I_Mortal-protected-manual-settlement-writer.mjs';
import {ProtectedManualSignedHistoryWriter} from '../src/I_Mortal-protected-manual-signed-history.mjs';
import {ProtectedManualSignedHistoryAdmission} from '../src/I_Mortal-manual-signed-history-admission.mjs';
import {createManualSignedHistoryPublication} from '../src/I_Mortal-manual-signed-history-publication.mjs';
import {ProtectedManualSignedHistoryPageResolver} from '../src/I_Mortal-manual-signed-history-page.mjs';
import {ProtectedHistoryPageRollover} from '../src/I_Mortal-protected-history-rollover.mjs';
import {ProtectedTransactionHistoryIndex} from '../src/I_Mortal-protected-history-index.mjs';
import {ProtectedTransactionHistoryPublisher} from '../src/I_Mortal-protected-history-publisher.mjs';
import {WalletExecutionJournal} from '../src/wallet-execution-journal.mjs';

const caller={accountId:'account',ownerDeviceId:'device',agentId:'agent',sessionId:'session'};
const scope={accountId:'account',ownerDeviceId:'device',sessionId:'session',page:1};
const hash='0x'+'b'.repeat(64),blockHash='0x'+'c'.repeat(64),requestId='manual-request';
const proof={chainId:'1',transactionHash:hash,blockNumber:100,blockHash};
const event={caller,requestId,reference:hash,status:'confirmed',chainSettlement:proof};
const row={id:'manual-row',type:'send',status:'pending',network:'ethereum',asset:'ETH',amount:'2',direction:'out',
 reference:hash,createdAt:1000,updatedAt:1000,origin:'manual',mode:'live',amountFormat:'display',fees:[]};
const denied={message:'PROTECTED_MANUAL_SETTLEMENT_HISTORY_DENIED_OR_UNCERTAIN'};
const targetDenied={message:'PROTECTED_MANUAL_SETTLEMENT_TARGET_REQUIRED'};
const planDigest='d'.repeat(64),signer='0x'+'1'.repeat(40);
const target={...caller,requestId,reference:hash,chainId:'1',page:1,recordId:row.id};
const mapping={...target,planDigest};
const draft={requestId,reference:hash,chainId:'1',page:1,recordId:row.id,planDigest};
const mappingBinding=value=>digest({protocol:'imortal-manual-settlement-target-v1',target:{...caller,...value}});
const mappingDenied={message:'PROTECTED_MANUAL_SETTLEMENT_MAPPING_DENIED_OR_UNCERTAIN'};
const journalRow={request_id:requestId,account:'account',device:'device',session:'session',
 plan_digest:planDigest,state:'confirmed',chain:'1',signer,nonce:0,tx_hash:hash};

async function fixture(t,initial=row){
 const directory=mkdtempSync('/tmp/imortal-manual-settlement-history-');
 let db, committed=0, targetReads=0, enabled=true;
 function reopen(){
  db?.close();
  db=new DatabaseSync(join(directory,'history.sqlite'));
  db.exec('PRAGMA synchronous=FULL;CREATE TABLE IF NOT EXISTS page(slot INTEGER PRIMARY KEY,payload TEXT NOT NULL)');
 }
 reopen();
 t.after(()=>{try{db.close();}finally{rmSync(directory,{recursive:true});}});
 const hooks={};
 const current=(page=1)=>JSON.parse(db.prepare('SELECT payload FROM page WHERE slot=?').get(page)?.payload??'null');
 const authority={requireCurrent:()=>true,requireSettlementCurrent:()=>enabled};
 const targets={async resolveSettlementTarget(){
  targetReads++;
  await hooks.target?.(targetReads);
  return {...target,status:'confirmed'};
 }};
 const checkpoints={readCurrent:(_owner,query)=>current(query.page)?.checkpoint??null};
 const records={readPage:(_owner,query)=>current(query.page)?.page??null};
 const commit={compareAndPublish(owner,intent){
  const before=current(intent.page.page);
  if(canonical(before?.checkpoint??null)!==canonical(intent.previous))return null;
  const {revision,pageDigest,page}=intent;
  const pageScope={...scope,page:page.page};
  const checkpointDigest=digest({scope:pageScope,pageDigest,revision});
  const checkpoint={...pageScope,revision,pageDigest,checkpointDigest};
  const payload=canonical({checkpoint,page});
  const result=before===null?db.prepare('INSERT OR IGNORE INTO page VALUES(?,?)').run(page.page,payload):
   db.prepare('UPDATE page SET payload=? WHERE slot=? AND payload=?').run(payload,page.page,canonical(before));
  if(result.changes!==1)return null;
  committed++;
  hooks.commit?.();
  return {revision,pageDigest,checkpointDigest};
 }};
 const ports={authority,targets,checkpoints,records,commit};
 const publisher=()=>new ProtectedTransactionHistoryPublisher(ports);
 if(initial!==null)await publisher().publish(caller,{page:1,hasMore:false,transactions:[initial]});
 return {reopen,current,publisher,hooks,committed:()=>committed,targetReads:()=>targetReads,
  revoke:()=>{enabled=false;},
  index:()=>new ProtectedTransactionHistoryIndex(checkpoints,records),
  signedWriter:(mapping,requireSignedHistoryCurrent)=>new ProtectedManualSignedHistoryWriter({
   ...ports,mapping,authority:{...authority,requireSignedHistoryCurrent},
  }),
  admission:mapping=>new ProtectedManualSignedHistoryAdmission({mapping,checkpoints,records}),
  pageResolver:(mapping,authority,rollover)=>new ProtectedManualSignedHistoryPageResolver({mapping,authority,checkpoints,records,rollover}),
  rollover:requireRolloverCurrent=>new ProtectedHistoryPageRollover({
   ...ports,authority:{...authority,requireRolloverCurrent},
  }),
  writer:(resolver=targets)=>new ProtectedManualSettlementHistoryWriter({...ports,targets:resolver})};
}

test('exact receipt replay survives reopening without a second history update',async t=>{
 const f=await fixture(t);
 await f.writer().recordVerifiedSettlement(event);
 f.reopen();
 await f.writer().recordVerifiedSettlement(event);
 assert.equal(f.committed(),2);
 const rows=(await f.index().readPage(caller,{page:1})).transactions;
 assert.deepEqual(rows,[{...row,status:'confirmed',chainSettlement:proof}]);
});

test('a different block or outcome cannot replace existing terminal history',async t=>{
 const f=await fixture(t);
 await f.writer().recordVerifiedSettlement(event);
 for(const replacement of [{...event,status:'failed'},{...event,chainSettlement:{...proof,blockHash:'0x'+'e'.repeat(64)}}])
  await assert.rejects(f.writer().recordVerifiedSettlement(replacement),denied);
 assert.equal(f.committed(),2);
});

test('foreign or missing rows cannot be inserted by a settlement receipt',async t=>{
 const f=await fixture(t,{...row,origin:'agent'});
 await assert.rejects(f.writer().recordVerifiedSettlement(event),denied);
 await f.publisher().publish(caller,{page:1,hasMore:false,transactions:[]});
 await assert.rejects(f.writer().recordVerifiedSettlement(event),denied);
 assert.equal(f.committed(),2);
 assert.deepEqual(f.current().page.transactions,[]);
});

test('a changed checkpoint cannot overwrite another writer’s page',async t=>{
 const f=await fixture(t);
 f.hooks.target=async count=>{
  if(count===2)await f.publisher().publish(caller,{page:1,hasMore:false,transactions:[{...row,amount:'3'}]});
 };
 await assert.rejects(f.writer().recordVerifiedSettlement(event),denied);
 assert.equal(f.committed(),2);
 assert.equal(f.current().page.transactions[0].amount,'3');
 assert.equal(f.current().page.transactions[0].status,'pending');
});

test('malformed receipt or request does not read the protected target',async t=>{
 const f=await fixture(t);
 for(const replacement of [{...event,reference:'malformed'},{...event,status:'pending'},
  {...event,chainSettlement:{...proof,chainId:1}},{...event,requestId:'bad request'}]){
  await assert.rejects(f.writer().recordVerifiedSettlement(replacement),denied);
 }
 assert.equal(f.targetReads(),0);
 assert.equal(f.committed(),1);
});

test('authorization lost during publication withholds completion without repeating the write',async t=>{
 const f=await fixture(t);
 f.hooks.commit=f.revoke;
 await assert.rejects(f.writer().recordVerifiedSettlement(event),denied);
 assert.equal(f.committed(),2);
});

test('a receipt outcome different from the journal cannot update history',async t=>{
 const f=await fixture(t);
 await assert.rejects(f.writer().recordVerifiedSettlement({...event,status:'failed'}),denied);
 assert.equal(f.committed(),1);
 assert.equal(f.current().page.transactions[0].status,'pending');
});

async function durableSettlement(t,status){
 const f=await fixture(t);
 const directory=mkdtempSync('/tmp/imortal-manual-execution-');
 const path=join(directory,'execution.sqlite');
 const mappingAuthority={requireMappingCurrent:(owner,binding)=>owner.agentId===caller.agentId&&binding===mappingBinding(draft)};
 const open=()=>new WalletExecutionJournal(path,{settlementMappingAuthority:mappingAuthority});
 let journal=open(),providerReads=0,pendingWrites=0;
 t.after(()=>{try{journal.close();}finally{rmSync(directory,{recursive:true});}});
 journal.reserve({caller,requestId,planDigest,chainId:1,signerAddress:signer,nonce:0});
 journal.transition(caller,requestId,'reserved','signing');
 journal.transition(caller,requestId,'signing','signed',hash);
 journal.transition(caller,requestId,'signed','broadcasting');
 journal.transition(caller,requestId,'broadcasting','pending');
 const impossible=()=>assert.fail('preparation, signing, or broadcast was attempted');
 const provider={broadcastTransaction:impossible,getCode:impossible,getNetwork:()=>{providerReads++;return {chainId:1};},
  getTransactionReceipt:()=>({hash,blockHash,blockNumber:100,status:status==='confirmed'?1:0}),
  getBlockNumber:()=>101,getBlock:()=>({hash:blockHash})};
 const binding=digest({protocol:'imortal-manual-settlement-history-v1',owner:caller,requestId,
  reference:hash,status,chainSettlement:proof});
 const authority={requireSettlementCurrent:(owner,actual)=>owner.accountId===caller.accountId&&actual===binding};
 const configuration={accountId:caller.accountId,ownerDeviceId:caller.ownerDeviceId,chainId:1};
 const nativeWallet=Object.fromEntries(['prepareExecution','verifyPreparedExecution','verifyExecutionPolicy',
  'verifyDeploymentPolicy','verifyManualSignerBinding','signManualTransaction'].map(name=>[name,impossible]));
 return {
  f,
  providerReads:()=>providerReads,
  pendingWrites:()=>pendingWrites,
  readExecution:()=>journal.read(caller,requestId),
  bind:()=>journal.settlementTargets().bindSettlementTarget(caller,draft,[]),
  reopen(){
   journal.close();
   journal=open();
   f.reopen();
  },
  reconcile(owner=caller){
   const resolver=new ProtectedManualSettlementTargetResolver({authority,registry:journal.settlementTargets().reader,journal});
   const executor=createNativeWalletExecutor({
    nativeHost:{liveExecutionEnabled:false},nativeWallet,provider,journal,clock:impossible,
    manifest:{...configuration,delegatedSigner:signer},settlementHistory:f.writer(resolver),
    signerConfiguration:{...configuration,provider:'imortal-tee-hsm',purpose:'manual-wallet',
     signerAddress:signer,keyFingerprint:'a'.repeat(64),
     keyRef:'projects/public-fixture/locations/public-region/keyRings/public-ring/cryptoKeys/public-key/cryptoKeyVersions/1'},
    recordVerifiedTransaction:()=>{pendingWrites++;impossible();},
   });
   return executor.reconcile(owner,requestId);
  },
 };
}

for(const status of ['confirmed','failed']){
 test(`SQLite execution and history publish the ${status} receipt once across reopen`,async t=>{
  const {f,readExecution,reopen,reconcile,bind}=await durableSettlement(t,status);
  await bind();
  assert.equal((await reconcile()).status,status);
  const persisted=readExecution();
  assert.equal(persisted.state,status);
  reopen();
  await bind();
  assert.equal((await reconcile()).status,status);
  assert.deepEqual(readExecution(),persisted);
  assert.equal(f.committed(),2);
  assert.deepEqual(f.current().page.transactions[0],{...row,status,chainSettlement:proof});
 });
}

test('a finalized SQLite execution completes history after its protected mapping becomes available',async t=>{
 const {f,readExecution,reopen,reconcile,bind,pendingWrites}=await durableSettlement(t,'confirmed');
 await assert.rejects(reconcile(),{message:'EXECUTION_RECEIPT_UNCERTAIN'});
 assert.equal(readExecution().state,'confirmed');
 assert.equal(f.current().page.transactions[0].status,'pending');
 assert.equal(f.committed(),1);
 reopen();
 await bind();
 assert.equal((await reconcile()).status,'confirmed');
 assert.equal(f.current().page.transactions[0].status,'confirmed');
 assert.equal(f.committed(),2);
 assert.equal(pendingWrites(),0);
});

test('native executor denies foreign deployments before reading the provider',async t=>{
 const {f,readExecution,reconcile,providerReads,pendingWrites}=await durableSettlement(t,'confirmed');
 for(const change of [{accountId:'other'},{ownerDeviceId:'other'}])
  await assert.rejects(reconcile({...caller,...change}),{message:'EXECUTION_RECEIPT_UNAVAILABLE'});
 assert.equal(providerReads(),0);
 assert.equal(pendingWrites(),0);
 assert.equal(f.committed(),1);
 assert.equal(readExecution().state,'pending');
});

async function signedPublication(t,destination=1){
 const f=await fixture(t,null);
 const directory=mkdtempSync('/tmp/imortal-manual-signed-history-');
 const path=join(directory,'execution.sqlite');
 const record={...row,id:'manual:'+requestId,status:'signed'};
 const targetDraft={...draft,recordId:record.id,page:destination};
 const input={caller,requestId,chainId:'1',planDigest,page:destination,record};
 const signatureBinding=digest({protocol:'imortal-manual-signed-history-v1',owner:caller,target:targetDraft,record});
 const authority={requireMappingCurrent:(_owner,binding)=>binding===mappingBinding(targetDraft)};
 const open=()=>new WalletExecutionJournal(path,{settlementMappingAuthority:authority});
 let journal=open();
 t.after(()=>{try{journal.close();}finally{rmSync(directory,{recursive:true});}});
 journal.reserve({caller,requestId,planDigest,chainId:1,signerAddress:signer,nonce:0});
 journal.transition(caller,requestId,'reserved','signing');
 return {
  f,input,targetDraft,
  sign:()=>journal.transition(caller,requestId,'signing','signed',hash),
  readExecution:()=>journal.read(caller,requestId),
  admission:()=>f.admission(journal.settlementTargets().reader),
  resolver:(authority,rollover)=>f.pageResolver(journal.settlementTargets().reader,authority,rollover),
  readMapping:()=>journal.settlementTargets().reader.readSettlementTarget(caller,requestId),
  reopen(){journal.close();journal=open();f.reopen();},
  recordSigned(change=input){
   return f.signedWriter(journal.settlementTargets(),(_owner,binding)=>binding===signatureBinding)
    .recordSignedHistory(change);
  },
  publication(resolveSignedHistoryPage,write){
   const writer=f.signedWriter(journal.settlementTargets(),(_owner,binding)=>binding===signatureBinding);
   return createManualSignedHistoryPublication({resolveSignedHistoryPage,
    recordSignedHistory:write??writer.recordSignedHistory.bind(writer)},journal);
  },
  async settle(){
   journal.transition(caller,requestId,'signed','broadcasting');
   journal.transition(caller,requestId,'broadcasting','pending');
   journal.transition(caller,requestId,'pending','confirmed');
   const settlementAuthority={requireSettlementCurrent:()=>true};
   const registry=journal.settlementTargets().reader;
   await f.writer(new ProtectedManualSettlementTargetResolver({authority:settlementAuthority,registry,journal}))
    .recordVerifiedSettlement(event);
  },
 };
}

const signedDenied={message:'PROTECTED_MANUAL_SIGNED_HISTORY_DENIED_OR_UNCERTAIN'};

test('protected signed history reserves the journal mapping, survives reopen and settles the same row',async t=>{
 const s=await signedPublication(t);
 await assert.rejects(s.recordSigned(),signedDenied);
 assert.equal(s.readMapping(),null);
 s.sign();
 await assert.rejects(s.recordSigned({...s.input,record:{...s.input.record,amount:'3'}}),signedDenied);
 assert.equal(s.f.current(),null);
 assert.equal(s.readMapping(),null);
 await s.recordSigned();
 assert.equal(canonical(s.readMapping()),canonical({...caller,...s.targetDraft}));
 s.reopen();
 await s.recordSigned();
 assert.equal(s.f.committed(),1);
 await s.settle();
 await assert.rejects(s.recordSigned(),signedDenied);
 assert.equal(s.f.committed(),2);
 assert.deepEqual(s.f.current().page.transactions,[{...s.input.record,status:'confirmed',chainSettlement:proof}]);
});

test('an uncertain signed publication resumes against its enrolled mapping without duplicating history',async t=>{
 const s=await signedPublication(t);
 s.sign();
 s.f.hooks.commit=()=>{throw Error('fixture commit acknowledgement lost');};
 await assert.rejects(s.recordSigned(),signedDenied);
 assert.equal(canonical(s.readMapping()),canonical({...caller,...s.targetDraft}));
 assert.equal(s.f.committed(),1);
 s.reopen();
 await s.recordSigned();
 assert.equal(s.f.committed(),1);
 assert.deepEqual(s.f.current().page.transactions,[s.input.record]);
});

const admissionDenied={message:'PROTECTED_MANUAL_SIGNED_HISTORY_REQUIRED'};

test('pre-broadcast admission requires the durable mapping and exact signed history row',async t=>{
 const s=await signedPublication(t);
 s.sign();
 await assert.rejects(s.admission().requireSignedHistory(caller,s.readExecution()),admissionDenied);
 await s.recordSigned();
 s.reopen();
 const row=s.readExecution(),admission=s.admission();
 assert.equal(await admission.requireSignedHistory(caller,row),true);
 assert.equal(s.f.committed(),1);
 for(const change of [{plan_digest:'e'.repeat(64)},{tx_hash:blockHash},{state:'pending'},{chain:'324'}])
  await assert.rejects(admission.requireSignedHistory(caller,{...row,...change}),admissionDenied);
 await assert.rejects(admission.requireSignedHistory({...caller,agentId:'other'},row),admissionDenied);
 await s.settle();
 await assert.rejects(admission.requireSignedHistory(caller,row),admissionDenied);
});

test('pre-broadcast admission denies page or mapping changes during check',async t=>{
 const s=await signedPublication(t);
 s.sign();
 await s.recordSigned();
 const row=s.readExecution(),mapping=s.readMapping();
 for(const change of ['mapping','page']){
  let reads=0;
  const admission=s.f.admission({async readSettlementTarget(){
   if(++reads!==2)return mapping;
   if(change==='mapping')return {...mapping,page:2};
   await s.f.publisher().publish(caller,{page:1,hasMore:false,transactions:[]});
   return mapping;
  }});
  await assert.rejects(admission.requireSignedHistory(caller,row),admissionDenied);
  assert.equal(reads,2);
 }
});

test('protected publication sends only the scoped signed reference to the page resolver',async t=>{
 const s=await signedPublication(t);
 s.sign();
 let resolutions=0;
 const publish=s.publication((owner,selection)=>{
  resolutions++;
  assert.deepEqual(owner,caller);
  const {page,...binding}=s.targetDraft;
  assert.deepEqual(selection,binding);
  assert.ok(Object.isFrozen(selection));
  return page;
 });
 await assert.rejects(publish(caller,requestId,'e'.repeat(64),s.input.record),signedDenied);
 assert.equal(resolutions,0);
 await publish(caller,requestId,planDigest,s.input.record);
 assert.equal(resolutions,1);
 assert.equal(await s.admission().requireSignedHistory(caller,s.readExecution()),true);
 assert.equal(s.f.committed(),1);
});

test('invalid page selection or uncertain publication cannot report success',async t=>{
 const s=await signedPublication(t);
 s.sign();
 let writes=0;
 const write=()=>{writes++;throw Error('synthetic store unavailable');};
 await assert.rejects(s.publication(()=>0,write)(caller,requestId,planDigest,s.input.record),signedDenied);
 assert.equal(writes,0);
 await assert.rejects(s.publication(()=>1,write)(caller,requestId,planDigest,s.input.record),signedDenied);
 assert.equal(writes,1);
 assert.equal(s.f.current(),null);
});

test('coordinator keeps publication under the treasury gate and before submission',()=>{
 const source=readFileSync(new URL('../src/chat-transactions.mjs',import.meta.url),'utf8');
 const execute=source.slice(source.indexOf('async execute(session,requestId)'));
 const positions=['requireAcceptedTreasuryJitSigning()','await executor.prepareBroadcast(',
  'structuredClone(activity)','await executor.publishSignedHistory(',
  'await executor.verifyOneShotPolicy(caller,currentSigner,{intent:entry.plan.intent,payload:entry.plan.payload})',
  'await executor.submit('].map((text,index)=>index===4?execute.lastIndexOf(text):execute.indexOf(text));
 assert.ok(positions.every((value,index)=>value>=0&&(index===0||value>positions[index-1])));
});

const pageDenied={message:'PROTECTED_MANUAL_SIGNED_HISTORY_PAGE_REQUIRED'};
const fullPage=Array.from({length:50},(_,index)=>({...row,id:'fixture-'+index}));

test('authorized page resolution keeps its durable destination after publication and reopen',async t=>{
 const s=await signedPublication(t);
 s.sign();
 const {page,...selection}=s.targetDraft;
 const allowed=[null,page].map(value=>digest({
  protocol:'imortal-manual-signed-history-page-v1',owner:caller,selection,page:value,
 }));
 const authority={requirePageCurrent:(owner,binding)=>owner.agentId===caller.agentId&&allowed.includes(binding)};
 const publish=()=>{
  const resolver=s.resolver(authority);
  return s.publication(resolver.resolveSignedHistoryPage.bind(resolver))(caller,requestId,planDigest,s.input.record);
 };
 await publish();
 s.reopen();
 await publish();
 assert.equal(s.f.committed(),1);
 const actual=s.resolver(authority);
 await assert.rejects(actual.resolveSignedHistoryPage({...caller,agentId:'foreign'},selection),pageDenied);
 assert.equal(s.readMapping().page,1);
});

test('page resolution follows existing pagination and denies a missing or full final page',async t=>{
 const s=await signedPublication(t);
 const {page,...selection}=s.targetDraft;
 const resolve=()=>s.resolver({requirePageCurrent:()=>true}).resolveSignedHistoryPage(caller,selection);
 await s.f.publisher().publish(caller,{page:1,hasMore:false,transactions:fullPage});
 await assert.rejects(resolve(),pageDenied);
 await s.f.publisher().publish(caller,{page:1,hasMore:true,transactions:fullPage});
 await assert.rejects(resolve(),pageDenied);
 await s.f.publisher().publish(caller,{page:2,hasMore:false,transactions:[]});
 assert.equal(await resolve(),2);
 assert.equal(s.readMapping(),null);
});

test('page resolution refuses an unbound duplicate and a mapping changed during selection',async t=>{
 const s=await signedPublication(t);
 const {page,...selection}=s.targetDraft;
 const authority={requirePageCurrent:()=>true};
 await s.f.publisher().publish(caller,{page:1,hasMore:false,transactions:[s.input.record]});
 await assert.rejects(s.resolver(authority).resolveSignedHistoryPage(caller,selection),pageDenied);
 await s.f.publisher().publish(caller,{page:1,hasMore:false,transactions:[]});
 let reads=0;
 const resolver=s.f.pageResolver({readSettlementTarget:()=>++reads===1?null:{...caller,...selection,page}},authority);
 await assert.rejects(resolver.resolveSignedHistoryPage(caller,selection),pageDenied);
 assert.equal(reads,2);
});

const rolloverDenied={message:'PROTECTED_HISTORY_ROLLOVER_DENIED_OR_UNCERTAIN'};

test('protected rollover resumes after either page write loses its acknowledgement',async t=>{
 for(const failAfter of [2,3]){
  const f=await fixture(t,null);
  await f.publisher().publish(caller,{page:1,hasMore:false,transactions:fullPage});
  f.hooks.commit=()=>{if(f.committed()===failAfter)throw Error('fixture acknowledgement lost');};
  await assert.rejects(f.rollover(()=>true).rollOver(caller,1),rolloverDenied);
  assert.equal(f.current(1).page.hasMore,failAfter===3);
  assert.deepEqual(f.current(2).page.transactions,[]);
  f.reopen();
  assert.equal(await f.rollover(()=>true).rollOver(caller,1),2);
  assert.equal(f.committed(),3);
  assert.equal(f.current(1).page.hasMore,true);
  assert.deepEqual(f.current(1).page.transactions,fullPage);
 }
});

test('protected rollover rejects unauthorized, unready and occupied successors',async t=>{
 const f=await fixture(t);
 await assert.rejects(f.rollover(()=>true).rollOver(caller,1),rolloverDenied);
 await assert.rejects(f.rollover(()=>true).rollOver(caller,1000),rolloverDenied);
 await f.publisher().publish(caller,{page:1,hasMore:false,transactions:fullPage});
 await assert.rejects(f.rollover(()=>false).rollOver(caller,1),rolloverDenied);
 assert.equal(f.current(2),null);
 await f.publisher().publish(caller,{page:2,hasMore:false,transactions:[row]});
 await assert.rejects(f.rollover(()=>true).rollOver(caller,1),rolloverDenied);
 assert.equal(f.committed(),3);
 assert.equal(f.current(1).page.hasMore,false);
});

test('protected rollover never overwrites a concurrent parent revision',async t=>{
 const f=await fixture(t,null);
 await f.publisher().publish(caller,{page:1,hasMore:false,transactions:fullPage});
 let calls=0;
 const changed=[{...fullPage[0],amount:'3'},...fullPage.slice(1)];
 const rollover=f.rollover(async()=>{
  if(++calls===3)await f.publisher().publish(caller,{page:1,hasMore:false,transactions:changed});
  return true;
 });
 await assert.rejects(rollover.rollOver(caller,1),rolloverDenied);
 assert.equal(f.current(1).page.hasMore,false);
 assert.deepEqual(f.current(1).page.transactions,changed);
 assert.equal(await f.rollover(()=>true).rollOver(caller,1),2);
 assert.deepEqual(f.current(1).page.transactions,changed);
});

test('authorized automatic rollover publishes the signed record on the verified successor',async t=>{
 const s=await signedPublication(t,2);
 s.sign();
 await s.f.publisher().publish(caller,{page:1,hasMore:false,transactions:fullPage});
 const authority={requirePageCurrent:()=>true};
 const rollover=s.f.rollover(()=>true);
 const resolver=s.resolver(authority,rollover);
 await s.publication(resolver.resolveSignedHistoryPage.bind(resolver))(caller,requestId,planDigest,s.input.record);
 assert.equal(s.f.current(1).page.hasMore,true);
 assert.deepEqual(s.f.current(1).page.transactions,fullPage);
 assert.deepEqual(s.f.current(2).page.transactions,[s.input.record]);
 assert.equal(s.readMapping().page,2);
 assert.equal(await s.admission().requireSignedHistory(caller,s.readExecution()),true);
 assert.equal(s.f.committed(),4);
});

test('automatic rollover checks successor authority before either write',async t=>{
 const s=await signedPublication(t,2);
 const {page,...selection}=s.targetDraft;
 await s.f.publisher().publish(caller,{page:1,hasMore:false,transactions:fullPage});
 const rejected=digest({protocol:'imortal-manual-signed-history-page-v1',owner:caller,selection,page});
 let rolloverCalls=0;
 const rollover={rollOver:()=>{rolloverCalls++;return page;}};
 const resolver=s.resolver({requirePageCurrent:(_owner,binding)=>binding!==rejected},rollover);
 await assert.rejects(resolver.resolveSignedHistoryPage(caller,selection),pageDenied);
 assert.equal(rolloverCalls,0);
 assert.equal(s.f.current(2),null);
 assert.equal(s.f.committed(),1);
});

test('concurrent automatic rollover creates one successor and admits a later retry',async t=>{
 const s=await signedPublication(t,2);
 const {page,...selection}=s.targetDraft;
 await s.f.publisher().publish(caller,{page:1,hasMore:false,transactions:fullPage});
 const resolve=()=>s.resolver({requirePageCurrent:()=>true},s.f.rollover(()=>true))
  .resolveSignedHistoryPage(caller,selection);
 const results=await Promise.allSettled([resolve(),resolve()]);
 assert.ok(results.some(result=>result.status==='fulfilled'&&result.value===page));
 assert.ok(results.every(result=>result.status==='fulfilled'?result.value===page:result.reason.message===pageDenied.message));
 assert.equal(await resolve(),page);
 assert.equal(s.f.committed(),3);
 assert.deepEqual(s.f.current(2).page.transactions,[]);
 assert.equal(s.readMapping(),null);
});

test('two durable writers cannot reserve the same final slot from the same page snapshot',async t=>{
 const f=await fixture(t,null);
 const directory=mkdtempSync('/tmp/imortal-manual-capacity-');
 const path=join(directory,'execution.sqlite');
 const authority={requireMappingCurrent:()=>true};
 const first=new WalletExecutionJournal(path,{settlementMappingAuthority:authority});
 const second=new WalletExecutionJournal(path,{settlementMappingAuthority:authority});
 t.after(()=>{try{first.close();second.close();}finally{rmSync(directory,{recursive:true});}});
 const ids=['contender-a','contender-b'],references=[hash,blockHash];
 const records=ids.map((id,index)=>({...row,id:'manual:'+id,status:'signed',reference:references[index]}));
 for(const [index,journal] of [first,second].entries()){
  const requestId=ids[index];
  journal.reserve({caller,requestId,planDigest,chainId:1,signerAddress:signer,nonce:index});
  journal.transition(caller,requestId,'reserved','signing');
  journal.transition(caller,requestId,'signing','signed',references[index]);
 }
 const starting=fullPage.slice(0,49);
 await f.publisher().publish(caller,{page:1,hasMore:false,transactions:starting});
 const firstMapping=first.settlementTargets(),secondMapping=second.settlementTargets();
 let winnerReserved,releaseWinner;
 const reserved=new Promise(resolve=>{winnerReserved=resolve;});
 const release=new Promise(resolve=>{releaseWinner=resolve;});
 const firstWriter=f.signedWriter({async bindSettlementTarget(...args){
  await firstMapping.bindSettlementTarget(...args);
  winnerReserved();
  await release;
 }},()=>true);
 const input=(index,page=1)=>({caller,requestId:ids[index],chainId:'1',planDigest,page,record:records[index]});
 const winner=firstWriter.recordSignedHistory(input(0));
 try{
  await Promise.race([reserved,winner]);
  assert.equal(f.current(1).page.transactions.length,49);
  await assert.rejects(f.signedWriter(secondMapping,()=>true).recordSignedHistory(input(1)),signedDenied);
  assert.equal(secondMapping.reader.readSettlementTarget(caller,ids[1]),null);
 }finally{releaseWinner();}
 await winner;
 assert.deepEqual(f.current(1).page.transactions,[...starting,records[0]]);
 const resolver=f.pageResolver(secondMapping.reader,{requirePageCurrent:()=>true},f.rollover(()=>true));
 const writer=f.signedWriter(secondMapping,()=>true);
 const publish=createManualSignedHistoryPublication({
  resolveSignedHistoryPage:resolver.resolveSignedHistoryPage.bind(resolver),
  recordSignedHistory:writer.recordSignedHistory.bind(writer),
 },second);
 await publish(caller,ids[1],planDigest,records[1]);
 assert.deepEqual(f.current(2).page.transactions,[records[1]]);
 assert.equal(secondMapping.reader.readSettlementTarget(caller,ids[1]).page,2);
 const admission=f.admission(secondMapping.reader);
 assert.equal(await admission.requireSignedHistory(caller,second.read(caller,ids[1])),true);
});

test('durable mapping requires a scoped execution, its fixed reference and current authority',async t=>{
 const directory=mkdtempSync('/tmp/imortal-manual-mapping-');
 const path=join(directory,'execution.sqlite');
 const existing=new WalletExecutionJournal(path);
 try{
  assert.throws(()=>existing.settlementTargets(),{message:'PROTECTED_MANUAL_SETTLEMENT_MAPPING_REQUIRED'});
  existing.reserve({caller,requestId,planDigest,chainId:1,signerAddress:signer,nonce:0});
 }finally{existing.close();}
 let permitted=false;
 const authority={requireMappingCurrent:()=>permitted};
 const journal=new WalletExecutionJournal(path,{settlementMappingAuthority:authority});
 t.after(()=>{try{journal.close();}finally{rmSync(directory,{recursive:true});}});
 const {reader,bindSettlementTarget}=journal.settlementTargets();
 const bind=(owner,value)=>bindSettlementTarget(owner,value,[]);
 assert.deepEqual(Object.keys(reader),['readSettlementTarget']);
 assert.equal(journal.read(caller,requestId).state,'reserved');
 await assert.rejects(bind(caller,draft),mappingDenied);
 permitted=true;
 await assert.rejects(bind(caller,draft),mappingDenied);
 journal.transition(caller,requestId,'reserved','signing');
 journal.transition(caller,requestId,'signing','signed',hash);
 for(const change of [{reference:blockHash},{chainId:'324'},{planDigest:'e'.repeat(64)},{requestId:'missing'}])
  await assert.rejects(bind(caller,{...draft,...change}),mappingDenied);
 await assert.rejects(bind({...caller,ownerDeviceId:'other'},draft),mappingDenied);
 assert.equal(reader.readSettlementTarget(caller,requestId),null);
 await bind(caller,draft);
 assert.equal(canonical(reader.readSettlementTarget(caller,requestId)),canonical(mapping));
 assert.equal(reader.readSettlementTarget({...caller,agentId:'other'},requestId),null);
 assert.equal(reader.readSettlementTarget({...caller,sessionId:'other'},requestId),null);
 await assert.rejects(bind(caller,{...draft,page:2}),mappingDenied);
 await assert.rejects(bind({...caller,agentId:'other'},draft),mappingDenied);
 const second='second-request';
 journal.reserve({caller,requestId:second,planDigest,chainId:1,signerAddress:signer,nonce:1});
 journal.transition(caller,second,'reserved','signing');
 journal.transition(caller,second,'signing','signed',blockHash);
 await assert.rejects(bind(caller,{...draft,requestId:second,reference:blockHash,page:2}),mappingDenied);
 assert.equal(reader.readSettlementTarget(caller,second),null);
 assert.equal(canonical(reader.readSettlementTarget(caller,requestId)),canonical(mapping));
});

test('an uncertain mapping authorization acknowledgement cannot replace a durable binding',async t=>{
 const directory=mkdtempSync('/tmp/imortal-manual-mapping-');
 let checks=0;
 const authority={requireMappingCurrent:()=>++checks!==2};
 const journal=new WalletExecutionJournal(join(directory,'execution.sqlite'),{settlementMappingAuthority:authority});
 t.after(()=>{try{journal.close();}finally{rmSync(directory,{recursive:true});}});
 const {reader,bindSettlementTarget}=journal.settlementTargets();
 const bind=(owner,value)=>bindSettlementTarget(owner,value,[]);
 journal.reserve({caller,requestId,planDigest,chainId:1,signerAddress:signer,nonce:0});
 journal.transition(caller,requestId,'reserved','signing');
 journal.transition(caller,requestId,'signing','signed',hash);
 await assert.rejects(bind(caller,draft),mappingDenied);
 assert.equal(canonical(reader.readSettlementTarget(caller,requestId)),canonical(mapping));
 await assert.rejects(bind(caller,{...draft,recordId:'replacement'}),mappingDenied);
 await bind(caller,draft);
 assert.equal(canonical(reader.readSettlementTarget(caller,requestId)),canonical(mapping));
});

test('target resolver returns only the frozen scoped descriptor and verified outcome',async()=>{
 for(const state of ['confirmed','failed']){
  const authority={requireSettlementCurrent:(owner,binding)=>owner.sessionId===caller.sessionId&&binding===planDigest};
  const registry={readSettlementTarget:(owner,id)=>owner.agentId===caller.agentId&&id===requestId?mapping:null};
  const journal={read:(_owner,id)=>id===requestId?{...journalRow,state}:null};
  const actual=await new ProtectedManualSettlementTargetResolver({authority,registry,journal})
   .resolveSettlementTarget(caller,requestId,planDigest);
  assert.deepEqual(actual,{...target,status:state});
  assert.ok(Object.isFrozen(actual));
 }
});

test('target resolver denies missing, cross-scope, misbound and nonterminal evidence',async()=>{
 const authority={requireSettlementCurrent:()=>true};
 for(const [mapped,execution] of [
  [null,journalRow],[{...mapping,agentId:'foreign'},journalRow],[{...mapping,page:1001},journalRow],
  [{...mapping,planDigest:'a'.repeat(64)},journalRow],[{...mapping,chainId:'324'},journalRow],
  [{...mapping,reference:blockHash},journalRow],[{...mapping,requestId:'other'},journalRow],
  [mapping,{...journalRow,account:'other'}],[mapping,{...journalRow,device:'other'}],
  [mapping,{...journalRow,session:'other'}],[mapping,{...journalRow,request_id:'other'}],
  [mapping,{...journalRow,state:'pending'}],[mapping,null],
 ]){
  const registry={readSettlementTarget:()=>mapped},journal={read:()=>execution};
  const resolver=new ProtectedManualSettlementTargetResolver({authority,registry,journal});
  await assert.rejects(resolver.resolveSettlementTarget(caller,requestId,planDigest),targetDenied);
 }
});

test('target resolver denies late state drift, revoked authority and substituted callbacks',async()=>{
 for(const change of ['mapping','journal','authority','method']){
  let authorizationReads=0,mappingReads=0,journalReads=0,replacementCalls=0;
  const authority={requireSettlementCurrent:()=>++authorizationReads!==3||change!=='authority'};
  const registry={readSettlementTarget:()=>++mappingReads===2&&change==='mapping'?{...mapping,page:2}:mapping};
  const journal={read:()=>{
   if(change==='method')registry.readSettlementTarget=()=>{replacementCalls++;return mapping;};
   return ++journalReads===2&&change==='journal'?{...journalRow,state:'failed'}:journalRow;
  }};
  const resolver=new ProtectedManualSettlementTargetResolver({authority,registry,journal});
  await assert.rejects(resolver.resolveSettlementTarget(caller,requestId,planDigest),targetDenied);
  assert.equal(replacementCalls,0);
 }
});

test('malformed or unauthorized target requests never read mapping or execution storage',async()=>{
 let authorityCalls=0,storageCalls=0;
 const authority={requireSettlementCurrent:()=>{authorityCalls++;return false;}};
 const registry={readSettlementTarget:()=>{storageCalls++;return mapping;}};
 const journal={read:()=>{storageCalls++;return journalRow;}};
 const resolver=new ProtectedManualSettlementTargetResolver({authority,registry,journal});
 await assert.rejects(resolver.resolveSettlementTarget(caller,requestId+'\n',planDigest),targetDenied);
 await assert.rejects(resolver.resolveSettlementTarget(caller,requestId,'bad'),targetDenied);
 assert.equal(authorityCalls,0);
 await assert.rejects(resolver.resolveSettlementTarget(caller,requestId,planDigest),targetDenied);
 assert.equal(authorityCalls,1);
 assert.equal(storageCalls,0);
});
