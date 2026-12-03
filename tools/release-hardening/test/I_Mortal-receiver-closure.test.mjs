// I_Mortal source/profile checks only: no package build or signing fixture.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {resolve,dirname,relative,sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {RECEIVER_SOURCES,CHANNEL_SOURCE,auditReceiverModule,buildModelReceiver} from '../build-model-receiver.mjs';
const root=resolve(dirname(fileURLToPath(import.meta.url)),'../../..');
const replySources=['trading-reply-envelope.mjs','trading-result-policy.mjs','trading-public-errors.mjs','exchange-connection-routes.mjs','agent-trade-performance.mjs']
 .map(name=>'components/account-authentication-host/wwwroot/'+name);

test('I_Mortal reply validators belong to the reviewed receiver inventory',()=>{
 for(const name of replySources)assert.ok(RECEIVER_SOURCES.includes(name),name);
 assert.equal(new Set(RECEIVER_SOURCES).size,RECEIVER_SOURCES.length);
});

test('I_Mortal tool-history and metadata helpers cannot be omitted from packages',()=>{
 for(const name of ['model-tool-history.mjs','private-store-parent-preflight.mjs','private-store-ancestor-policy.mjs'])
  assert.ok(RECEIVER_SOURCES.includes('components/local-trading-agent/src/'+name));
});

test('I_Mortal parent preflight has only its exact metadata imports',()=>{
 const name='components/local-trading-agent/src/private-store-parent-preflight.mjs';
 assert.doesNotThrow(()=>auditReceiverModule('import {lstatSync} from "node:fs"; import {dirname} from "node:path";',name));
 for(const source of ['import {readFileSync} from "node:fs";','import {writeFileSync} from "node:fs";','import {openSync} from "node:fs";','import {exec} from "node:child_process";','const value=process.env;'])
  assert.throws(()=>auditReceiverModule(source,name));
 assert.throws(()=>auditReceiverModule('import {lstatSync} from "node:fs";','components/local-trading-agent/src/private-store-ancestor-policy.mjs'));
});

for(const channel of [false,true])test(`I_Mortal ${channel?'channel':'base'} receiver imports close over the exact public inventory`,async()=>{
 const expected=new Set([...RECEIVER_SOURCES,...(channel?[CHANNEL_SOURCE]:[])]);
 const queue=['model-completion-receiver','model-completion-ledger','bankr-model-broker',...(channel?['model-receiver-channel']:[])]
  .map(name=>'components/local-trading-agent/src/'+name+'.mjs');
 const seen=new Set();
 while(queue.length){
  const name=queue.pop();if(seen.has(name))continue;
  assert.ok(expected.has(name),`unlisted dependency: ${name}`);seen.add(name);
  const text=await readFile(resolve(root,name),'utf8');
  if(!name.endsWith('.mjs'))continue;
  for(const specifier of auditReceiverModule(text,name)){
   if(specifier.startsWith('node:'))continue;
   assert.ok(specifier.startsWith('.'),'unreviewed external import');
   queue.push(relative(root,resolve(dirname(resolve(root,name)),specifier)).split(sep).join('/'));
  }
 }
 assert.deepEqual([...seen].sort(),[...expected].sort());
});

test('I_Mortal reply modules cannot add shell or ambient credential imports',()=>{
 for(const name of replySources){
  for(const source of ['import {exec} from "node:child_process";','const value=process.env;','import("./private.mjs");'])
   assert.throws(()=>auditReceiverModule(source,name));
 }
});

test('I_Mortal source closure correction does not bypass pre-build denial',async()=>{
 await assert.rejects(buildModelReceiver({root,output:resolve(root,'artifacts/NOT_CREATED_BY_THIS_TEST'),target:'linux'}),
  /^Error: I_Mortal_PREBUILD_SECURITY_DENIED$/);
});
