import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url);
const {publicDeviceSession,publicLinkedDevices,publicSharedDevices}=await import(new URL('public-device-records.mjs',root));
const h=n=>String(n).repeat(64);let checks=0,reads=0;
const proxy=value=>new Proxy(value,{get(){reads++;throw Error('PUBLIC_FIELD_GET_MUST_NOT_RUN');}});
const session={account_ref:h(1),device_ref:h(2),key_fingerprint:h(3),authorization_epoch:1};
assert.deepEqual(publicDeviceSession(proxy(session)),session);checks++;
assert.equal(reads,0);checks++;
for(const platform of ['Windows','Linux','Android','iOS','macOS'])for(const shared of [false,true]){
 const row=shared?{device_ref:h(2),relationship_ref:h(3),label:'Shared',platform,can_unshare:true}:{device_ref:h(2),label:'Recovery',platform,can_unlink:true};
 const project=shared?publicSharedDevices:publicLinkedDevices;
 const projected=project(proxy([proxy(row)]));
 assert.deepEqual(projected,[row]);checks++;
 assert.equal(reads,0);checks++;
 assert(Object.isFrozen(projected)&&Object.isFrozen(projected[0]));checks++;
 row.label='Changed';assert.notEqual(projected[0].label,row.label);checks++;
}
for(const project of [publicLinkedDevices,publicSharedDevices]){
 for(const value of [new Array(1),Array.from({length:129},()=>({})),Object.defineProperty([],Symbol('extra'),{value:true})]){
  assert.throws(()=>project(value),/PUBLIC_LINKED_DEVICE_LIST_REQUIRED/);checks++;
 }
 const array=new Proxy([],{ownKeys(){throw Error('SENSITIVE_TEST_CANARY');}});
 assert.throws(()=>project(array),error=>error.message==='PUBLIC_LINKED_DEVICE_LIST_REQUIRED');checks++;
}
const shared={device_ref:h(2),relationship_ref:h(3),label:'Shared',platform:'iOS'};
assert.equal(publicSharedDevices(proxy([proxy(shared)]))[0].can_unshare,false);checks++;
assert.throws(()=>publicSharedDevices([new Proxy(shared,{getOwnPropertyDescriptor(){throw Error('SENSITIVE_TEST_CANARY');}})]),error=>error.message==='PUBLIC_SHARED_DEVICE_FIELDS_REQUIRED');checks++;
assert.equal(reads,0);checks++;
console.log(`Passed ${checks} descriptor-only session, linked/shared-device and array checks across five platform labels. Synthetic public metadata only.`);
