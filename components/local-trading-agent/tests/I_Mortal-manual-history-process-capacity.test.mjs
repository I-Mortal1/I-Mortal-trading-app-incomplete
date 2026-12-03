import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {createInterface} from 'node:readline';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {WalletExecutionJournal} from '../src/wallet-execution-journal.mjs';
import {digest} from '../src/I_Mortal-public-canonical.mjs';

const caller={accountId:'public-account',ownerDeviceId:'public-device',sessionId:'public-session',agentId:'public-agent'};
const signerAddress='0x'+'1'.repeat(40);
const observed=Object.freeze(Array.from({length:49},(_,index)=>'prior-row-'+index));
const target=role=>({requestId:'request-'+role,recordId:'manual:request-'+role,planDigest:role.repeat(64),
 chainId:'1',reference:'0x'+role.repeat(64),page:1});

async function contender(path,role){
 assert.ok(['a','b'].includes(role));
 const draft=target(role);
 const authorized=digest({protocol:'imortal-manual-settlement-target-v1',target:{...caller,...draft}});
 const journal=new WalletExecutionJournal(path,{settlementMappingAuthority:{
  requireMappingCurrent:(owner,binding)=>owner.agentId===caller.agentId&&binding===authorized,
 }});
 const input=createInterface({input:process.stdin,crlfDelay:Infinity});
 try{
  const {requestId,planDigest,reference}=draft;
  journal.reserve({caller,requestId,planDigest,chainId:1,signerAddress,nonce:role==='a'?1:2});
  journal.transition(caller,requestId,'reserved','signing');
  journal.transition(caller,requestId,'signing','signed',reference);
  const commands=input[Symbol.asyncIterator]();
  console.log('ready');
  assert.equal((await commands.next()).value,'reserve');
  const {bindSettlementTarget,reader}=journal.settlementTargets();
  let reserved=true;
  try{await bindSettlementTarget(caller,draft,observed);}
  catch(error){
   assert.equal(error.message,'PROTECTED_MANUAL_SETTLEMENT_MAPPING_DENIED_OR_UNCERTAIN');
   reserved=false;
  }
  assert.equal(reader.readSettlementTarget(caller,requestId)?.page??null,reserved?1:null);
  console.log(reserved?'reserved':'denied');
 }finally{
  input.close();
  journal.close();
 }
}

if(process.argv[2]==='--contender'){
 await contender(process.argv[3],process.argv[4]);
}else{
 test('separate processes serialize durable reservations for the last protected history slot',{timeout:15000},async()=>{
  const directory=mkdtempSync('/tmp/imortal-history-capacity-process-');
  const path=join(directory,'execution.sqlite');
  const open=()=>new WalletExecutionJournal(path,{settlementMappingAuthority:{requireMappingCurrent:()=>false}});
  const contenders=[];
  try{
   // Initialize the disposable schema before launching either contender.
   open().close();
   for(const role of ['a','b']){
    const processHandle=spawn(process.execPath,['--import',
     '/work/artifacts/I_Mortal-manual-reconciliation-readback-preparation-20261118/input/deny-private-apis.mjs',
     fileURLToPath(import.meta.url),'--contender',path,role],{env:{},stdio:['pipe','pipe','pipe']});
    const output=createInterface({input:processHandle.stdout,crlfDelay:Infinity});
    let diagnostic='';
    processHandle.stderr.on('data',chunk=>{diagnostic=(diagnostic+chunk).slice(-2000);});
    const exit=new Promise(resolve=>{
     processHandle.once('error',error=>{diagnostic=String(error);});
     processHandle.once('close',(code,signal)=>resolve({code,signal,diagnostic}));
    });
    contenders.push({role,processHandle,output,lines:output[Symbol.asyncIterator](),exit});
   }
   assert.deepEqual(await Promise.all(contenders.map(async child=>(await child.lines.next()).value)),['ready','ready']);
   for(const child of contenders)child.processHandle.stdin.end('reserve\n');
   const results=await Promise.all(contenders.map(async child=>(await child.lines.next()).value));
   assert.deepEqual([...results].sort(),['denied','reserved']);
   for(const child of contenders){
    assert.equal((await child.lines.next()).done,true);
    const exit=await child.exit;
    assert.equal(exit.signal,null,exit.diagnostic);
    assert.equal(exit.code,0,exit.diagnostic);
   }

   const journal=open();
   try{
    const {reader}=journal.settlementTargets();
    for(const [index,child] of contenders.entries()){
     const draft=target(child.role);
     const mapped=reader.readSettlementTarget(caller,draft.requestId);
     assert.deepEqual(mapped===null?null:{...mapped},results[index]==='reserved'?{...caller,...draft}:null);
     assert.equal(journal.read(caller,draft.requestId).state,'signed');
     assert.equal(reader.readSettlementTarget({...caller,ownerDeviceId:'foreign'},draft.requestId),null);
    }
   }finally{journal.close();}
  }finally{
   for(const child of contenders){
    child.output.close();
    if(child.processHandle.exitCode===null&&child.processHandle.signalCode===null)child.processHandle.kill();
   }
   await Promise.all(contenders.map(child=>child.exit));
   rmSync(directory,{recursive:true});
  }
 });
}
