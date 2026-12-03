import test from 'node:test';
import assert from 'node:assert/strict';
import {createPublicKey} from 'node:crypto';
import {SignedRuntimeReleaseVerifier} from '../src/signed-runtime-release.mjs';
const publicKey=createPublicKey({key:Buffer.from('302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a','hex'),format:'der',type:'spki'});
function verifier(){return new SignedRuntimeReleaseVerifier({publicKey,currentRelease:()=>{throw Error('must not call');},immutableInstallation:()=>{throw Error('must not call');},clock:()=>{throw Error('must not call');}});}
test('direct verifier rejects option getters without invoking them',async()=>{
 let calls=0;const options={manifest:{},entry:'public'};Object.defineProperty(options,'root',{enumerable:true,get(){calls++;return 'public';}});
 await assert.rejects(verifier().verify(options),/SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED/);assert.equal(calls,0);
});
test('direct verifier rejects nested manifest getters without invoking them',async()=>{
 let calls=0;const manifest={};Object.defineProperty(manifest,'payload',{enumerable:true,get(){calls++;return {};}});
 await assert.rejects(verifier().verify({root:'public',entry:'public',manifest}),/SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED/);assert.equal(calls,0);
});
test('direct verifier rejects proxies without running traps',async()=>{
 let calls=0;const proxy=new Proxy({},{ownKeys(){calls++;throw Error('active');},get(){calls++;throw Error('active');},getPrototypeOf(){calls++;throw Error('active');}});
 for(const options of [proxy,{root:'public',entry:'public',manifest:proxy}])await assert.rejects(verifier().verify(options),/SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED/);
 assert.equal(calls,0);
});
