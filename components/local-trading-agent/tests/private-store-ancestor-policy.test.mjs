// I_Mortal portable public metadata checks; no platform/store acceptance.
import test from 'node:test';
import assert from 'node:assert/strict';
import {requirePrivatePosixAncestor as check} from '../src/private-store-ancestor-policy.mjs';
test('private root and current-user directories remain valid',()=>{
 for(const [mode,owner] of [[0o40700,1000],[0o40755,0],[0o40755,1000],[0o41777,0]])
  assert.doesNotThrow(()=>check(mode,owner,1000));
});
test('writable ancestors and non-root sticky directories deny',()=>{
 for(const [mode,owner] of [[0o40777,1000],[0o40770,1000],[0o40777,0],[0o41777,1000]])
  assert.throws(()=>check(mode,owner,1000),/^Error: PRIVATE_STORE_ANCESTOR_REQUIRED$/);
});
test('foreign owner, symlink and regular-file metadata deny',()=>{
 for(const [mode,owner] of [[0o40755,2000],[0o120777,1000],[0o100600,1000]])
  assert.throws(()=>check(mode,owner,1000),/^Error: PRIVATE_STORE_ANCESTOR_REQUIRED$/);
});
test('metadata is never coerced through active hooks',()=>{
 const active={valueOf(){throw Error('HOOK');},toString(){throw Error('HOOK');}};
 for(const value of [active,NaN,Infinity,-1,true,'1000',null,undefined,2**40]){
  assert.throws(()=>check(value,1000,1000),/^Error: PRIVATE_STORE_ANCESTOR_REQUIRED$/);
  assert.throws(()=>check(0o40700,value,1000),/^Error: PRIVATE_STORE_ANCESTOR_REQUIRED$/);
  assert.throws(()=>check(0o40700,1000,value),/^Error: PRIVATE_STORE_ANCESTOR_REQUIRED$/);
 }
});
