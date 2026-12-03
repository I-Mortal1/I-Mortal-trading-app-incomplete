import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {runtimeReleaseFixture} from './runtime-release-fixture.mjs';
import {SignedRuntimeReleaseVerifier} from '../src/signed-runtime-release.mjs';
// Operator-only software fixture: real synthetic release signatures, not hardware acceptance.
test('concurrent different releases cannot both pass the process release latch',{timeout:10000},async()=>{
 const roots=[],gates=[];
 const {loadNativeRuntime:load}=await import('../src/native-worker.mjs?I_Mortal-concurrent-release-test');
 try{
  for(let index=0;index<2;index++){
   const root=await mkdtemp(join(tmpdir(),'imortal-release-race-'));roots.push(root);
   const entry=join(root,'runtime.mjs'),source=`globalThis.__I_Mortal_race_${index}=true;export function createNativeTradingRuntime(){return {nativeHost:{}};}`;
   await writeFile(entry,source);delete globalThis['__I_Mortal_race_'+index];
   const fixture=await runtimeReleaseFixture(root,{runtimeModule:entry,runtimeSha256:createHash('sha256').update(source).digest('hex')});
   let resume,entered,calls=0;
   const ready=new Promise(r=>entered=r),wait=new Promise(r=>resume=r);
   const verifier=new SignedRuntimeReleaseVerifier({publicKey:fixture.key.publicKey,clock:()=>1001,immutableInstallation:async d=>d.root===root,currentRelease:async()=>{if(++calls===3){entered();await wait;}return true;}});
   const task=load(fixture.config,{runtimeReleaseVerifier:verifier});
   // Attach rejection handler immediately while the two verifiers rendezvous.
   const outcome=task.then(value=>({value}),error=>({error}));
   gates.push({ready,resume,outcome});
  }
  await Promise.all(gates.map(g=>g.ready));
  gates[0].resume();assert.ok((await gates[0].outcome).value);
  assert.equal(globalThis.__I_Mortal_race_0,true);
  gates[1].resume();const second=await gates[1].outcome;
  assert.equal(second.error?.message,'NATIVE_RUNTIME_RESTART_REQUIRED');
  assert.equal(globalThis.__I_Mortal_race_1,undefined);
 }finally{
  for(const gate of gates)gate.resume();await Promise.all(gates.map(g=>g.outcome));
  for(const root of roots)await rm(root,{recursive:true,force:true});
  delete globalThis.__I_Mortal_race_0;delete globalThis.__I_Mortal_race_1;
 }
});
