import {test} from 'node:test';
import assert from 'node:assert/strict';
import {reviewAuthenticationBinding as review} from './I_Mortal-authentication-binding-review.mjs';
const spki=Buffer.from('3059301306072a8648ce3d020106082a8648ce3d03010703420004'+
 '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'+
 '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5','hex');
const fp=Buffer.from(await crypto.subtle.digest('SHA-256',spki)).toString('hex');
const candidate={account:'account_1',authentication_fingerprint:fp,authority_epoch:'1',device:'device_1',key_version:'auth_1',
 original_fingerprint:'1'.repeat(64),protocol:'imortal-authentication-enrollment-v2',public_spki:spki.toString('base64url'),
 role:'account_authentication',scope:'treasury/tenant_1/account_1/account_authentication/device_1/auth_1',tenant:'tenant_1'};
const snapshot={account:'account_1',agent_fingerprint:'2'.repeat(64),authentication_fingerprint:fp,authority_epoch:'1',
 device:'device_1',key_version:'auth_1',manual_fingerprint:'3'.repeat(64),original_fingerprint:'1'.repeat(64),platform:'windows',
 protocol:'imortal-authentication-binding-snapshot-v2',registry_revision:'1',scope:candidate.scope,status:'active',
 tenant:'tenant_1',transaction_approval_fingerprint:'4'.repeat(64)};
const raw=value=>JSON.stringify(Object.fromEntries(Object.entries(value).sort(([a],[b])=>a<b?-1:a>b?1:0)));
const wire=value=>new TextEncoder().encode(raw(value));
const denied=async(c,s)=>assert.rejects(review(c,s),{message:'AUTHENTICATION_BINDING_REVIEW_DENIED'});
test('all five platforms preserve explicitly unverified immutable review',async()=>{
 for(const platform of ['windows','linux','android','ios','macos']){
  const result=await review(wire(candidate),wire({...snapshot,platform}));
  assert.equal(result.kind,'unverified-authentication-binding-review');
  assert(Object.isFrozen(result));assert(Object.isFrozen(result.snapshot));assert(Object.isFrozen(result.candidate));
  assert.equal(result.snapshot.platform,platform);assert(!('verified' in result));assert(!('canSign' in result));
 }
});
test('reject every changed account/device/key/epoch binding',async()=>{
 for(const key of ['tenant','account','device','key_version','original_fingerprint','authentication_fingerprint','authority_epoch','scope'])
  await denied(wire(candidate),wire({...snapshot,[key]:key.endsWith('fingerprint')?'5'.repeat(64):key==='authority_epoch'?'2':'other'}));
});
test('all five signing role fingerprints must be distinct',async()=>{
 const roles=['original_fingerprint','authentication_fingerprint','transaction_approval_fingerprint','manual_fingerprint','agent_fingerprint'];
 for(const first of roles)for(const second of roles)if(first!==second)
  await denied(wire(candidate),wire({...snapshot,[first]:snapshot[second]}));
});
test('revoked, pending and unknown states never pass comparison',async()=>{
 for(const status of ['revoked','pending','deleted','ACTIVE',''])await denied(wire(candidate),wire({...snapshot,status}));
});
test('reject incomplete roles and null fingerprints',async()=>{
 for(const key of ['agent_fingerprint','manual_fingerprint','transaction_approval_fingerprint']){
  const missing={...snapshot};delete missing[key];await denied(wire(candidate),wire(missing));
  for(const value of ['',null,'0'.repeat(64)])await denied(wire(candidate),wire({...snapshot,[key]:value}));
 }
});
test('browser is a bridge, not an independently enrolled hardware platform',async()=>{
 for(const platform of ['browser','web','unknown','WINDOWS'])await denied(wire(candidate),wire({...snapshot,platform}));
});
test('reject duplicate and noncanonical snapshot fields',async()=>{
 for(const text of [' '+raw(snapshot),raw(snapshot).replace('{','{"account":"other",'),'\uFEFF'+raw(snapshot)])
  await denied(wire(candidate),new TextEncoder().encode(text));
});
test('reject client authority flags, secrets and executable fields',async()=>{
 for(const key of ['hardwareVerified','verified','canSign','private_key','command','policy','signature'])
  await denied(wire(candidate),wire({...snapshot,[key]:'synthetic forbidden input'}));
});
test('bound revision and epoch to canonical safe positive integers',async()=>{
 for(const key of ['registry_revision','authority_epoch'])for(const value of ['0','01','-1','9007199254740992',1,true])
  await denied(wire(candidate),wire({...snapshot,[key]:value}));
});
test('both inputs are bounded byte data, never objects or callbacks',async()=>{
 await denied(candidate,wire(snapshot));await denied(wire(candidate),snapshot);
 await denied(new Uint8Array(4097),wire(snapshot));await denied(wire(candidate),new Uint8Array(4097));
 await denied(new Uint8Array([255]),wire(snapshot));await denied(wire(candidate),new Uint8Array([255]));
});
test('snapshot input is copied before asynchronous key validation',async()=>{
 const bytes=wire(snapshot),operation=review(wire(candidate),bytes);bytes.fill(0);
 assert.equal((await operation).snapshot.account,'account_1');
});
test('unassigned trading roles do not block authentication comparison',async()=>{
 const state={...snapshot,agent_fingerprint:'unassigned',manual_fingerprint:'unassigned',transaction_approval_fingerprint:'unassigned'};
 assert.equal((await review(wire(candidate),wire(state))).snapshot.agent_fingerprint,'unassigned');
 for(const key of ['original_fingerprint','authentication_fingerprint'])await denied(wire(candidate),wire({...state,[key]:'unassigned'}));
});
