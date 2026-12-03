// I_Mortal trusted operator test: two fixed workers, synthetic SQLite only.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {rmSync} from 'node:fs';
import {mkdtempSync} from './private-temp.mjs';
import {TradingStore} from '../src/storage.mjs';
const worker=fileURLToPath(new URL('./fixtures/I_Mortal-cancel-writer.mjs',import.meta.url));
function launch(path,target){
 const child=spawn(process.execPath,[worker,path,target],{shell:false,windowsHide:true,stdio:['pipe','pipe','pipe']});let output='',readyYes,readyNo;
 const ready=new Promise((yes,no)=>{readyYes=yes;readyNo=no;}),closed=new Promise(resolve=>child.once('close',(code,signal)=>resolve({code,signal})));
 const timer=setTimeout(()=>readyNo(Error('I_Mortal_TEST_WORKER_NOT_READY')),15000);
 child.on('error',()=>readyNo(Error('I_Mortal_TEST_WORKER_FAILED')));child.stdin.on('error',()=>{});child.stderr.on('data',()=>{});
 child.stdout.on('data',chunk=>{output+=chunk.toString('utf8');if(output.length>128){child.kill('SIGKILL');readyNo(Error('I_Mortal_TEST_WORKER_OUTPUT_INVALID'));}else if(output.startsWith('I_Mortal_READY\n')){clearTimeout(timer);readyYes();}});
 closed.then(()=>{clearTimeout(timer);readyNo(Error('I_Mortal_TEST_WORKER_CLOSED'));});
 const result=closed.then(({code,signal})=>{assert.equal(code,0);assert.equal(signal,null);assert.match(output,/^I_Mortal_READY\nI_Mortal_(WIN|LOSE)\n$/);return output.includes('I_Mortal_WIN');});result.catch(()=>{});
 return {child,ready,closed,result};
}
for(const distinct of [false,true])test(distinct?'different account/grant scopes admit independent cancellation reservations':'two processes admit exactly one cancellation reservation for the same order',{timeout:45000},async()=>{
 const root=mkdtempSync(join(tmpdir(),'imortal-cancel-writers-')),path=join(root,'journal.db'),workers=[];let store;
 try{
  store=new TradingStore(path);for(const [accountId,grantId] of [['public-account','public-grant'],['other-account','other-grant']]){await store.reserve({accountId,grantId,intentId:'public-intent',notional:'1',maximum:'2'});await store.record(grantId,'public-intent','submitted','public-order');}store.close();store=null;
  for(const target of ['first',distinct?'second':'first']){const entry=launch(path,target);workers.push(entry);await entry.ready;}
  for(const entry of workers)entry.child.stdin.end('I_Mortal_GO\n');
  const results=await Promise.race([Promise.all(workers.map(entry=>entry.result)),new Promise((_,reject)=>{const timer=setTimeout(()=>reject(Error('I_Mortal_TEST_WRITERS_TIMEOUT')),15000);timer.unref();})]);
  assert.equal(results.filter(Boolean).length,distinct?2:1);store=new TradingStore(path);
  await assert.rejects(store.reserveCancellation('public-account','public-grant','public-order'),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
  if(distinct)await assert.rejects(store.reserveCancellation('other-account','other-grant','public-order'),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
 }finally{for(const entry of workers)if(entry.child.exitCode===null&&entry.child.signalCode===null)entry.child.kill('SIGKILL');await Promise.all(workers.map(entry=>entry.closed));store?.close();rmSync(root,{recursive:true,force:true});}
});
