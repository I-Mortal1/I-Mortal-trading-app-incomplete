import test from 'node:test';
import assert from 'node:assert/strict';
import {SignedRuntimeReleaseVerifier as Verifier} from '../src/signed-runtime-release.mjs';
const h='a'.repeat(64);
test('public code and package metadata paths remain usable',()=>{
 assert.equal(Verifier.isPublicInventory({'runtime.mjs':h,'node_modules/public-package/index.js':h,'package.json':h,'assets/icon.png':h}),true);
});
test('private-material containers are denied by path without reading contents',()=>{
 for(const path of ['.env','.ENV.production','credentials.json','nested/secrets/config.json','.ssh/id_rsa','.aws/config','.npmrc','.netrc','private-review/report.json','keys/owner.key','keys/key.pem','vault.p12','vault.pfx','wallet.keystore','vault.kdbx','debug.map','crash.dmp','App.dSYM/info'])assert.equal(Verifier.isPublicInventory({[path]:h}),false,path);
});
test('noncanonical paths and invalid hash records are denied',()=>{
 for(const path of ['/root/runtime.mjs','../runtime.mjs','a/../b.mjs','a//b.mjs','C:/runtime.mjs','a\\b.mjs'])assert.equal(Verifier.isPublicInventory({[path]:h}),false);
 for(const value of ['',null,true,'g'.repeat(64)])assert.equal(Verifier.isPublicInventory({'runtime.mjs':value}),false);
});
test('inventory getters and proxies are never executed',()=>{
 let calls=0;const fields={};Object.defineProperty(fields,'runtime.mjs',{enumerable:true,get(){calls++;return h;}});
 const proxy=new Proxy({},{ownKeys(){calls++;throw Error('active');},getPrototypeOf(){calls++;throw Error('active');}});
 assert.equal(Verifier.isPublicInventory(fields),false);assert.equal(Verifier.isPublicInventory(proxy),false);assert.equal(calls,0);
});
test('empty oversized cyclic and nonrecord inventories are denied',()=>{
 const large=Object.fromEntries(Array.from({length:10001},(_,i)=>['f'+i+'.mjs',h]));const cycle={};cycle.loop=cycle;
 for(const value of [{},large,cycle,[],null,'runtime.mjs'])assert.equal(Verifier.isPublicInventory(value),false);
});
