// I_Mortal trusted operator test only. Fixed worker, synthetic public metadata,
// no shell, credentials, keys, signatures, network or app/model tool registration.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {rmSync} from 'node:fs';
import {mkdtempSync} from './private-temp.mjs';
import {TradingStore} from '../src/storage.mjs';
const worker=fileURLToPath(new URL('./fixtures/I_Mortal-cancel-crash-worker.mjs',import.meta.url));
for(const stage of ['reserved','acknowledged','uncertain'])test('committed cancellation '+stage+' survives forced worker termination',{timeout:30000},async()=>{
 const root=mkdtempSync(join(tmpdir(),'imortal-cancel-crash-')),path=join(root,'journal.db');let child,closed,store;
 try{
  child=spawn(process.execPath,[worker,path,stage],{shell:false,windowsHide:true,stdio:['ignore','pipe','pipe']});
  closed=new Promise(resolve=>child.once('close',(code,signal)=>resolve({code,signal})));
  await new Promise((resolve,reject)=>{
   let output='',settled=false;const timer=setTimeout(()=>finish(false),15000);
   const finish=ok=>{if(settled)return;settled=true;clearTimeout(timer);ok?resolve():reject(Error('I_Mortal_TEST_WORKER_NOT_READY'));};
   child.once('error',()=>finish(false));child.once('close',()=>finish(false));
   child.stdout.on('data',chunk=>{if(settled)return;output+=chunk.toString('utf8');if(output.length>64||!'I_Mortal_COMMITTED\n'.startsWith(output))finish(false);else if(output==='I_Mortal_COMMITTED\n')finish(true);});
   // Drain, but do not expose arbitrary worker diagnostics in logs.
   child.stderr.on('data',()=>{});
  });
  assert.equal(child.kill('SIGKILL'),true);const outcome=await closed;assert(outcome.signal!==null||outcome.code!==0);
  store=new TradingStore(path);assert.equal(store.hasOrder('public-account','public-grant','public-order'),true);
  const observed=store.cancellationObservation('public-account','public-grant','public-order');
  if(stage==='reserved')assert.equal(observed,null);else assert.equal(observed.outcome,stage);
  await assert.rejects(store.reserveCancellation('public-account','public-grant','public-order'),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
  await assert.rejects(store.reserve({accountId:'public-account',grantId:'public-grant',intentId:'public-intent',notional:'1',maximum:'2'}),/DUPLICATE_INTENT/);
 }finally{
  if(child&&child.exitCode===null&&child.signalCode===null)child.kill('SIGKILL');if(closed)await closed;
  store?.close();rmSync(root,{recursive:true,force:true});
 }
});
