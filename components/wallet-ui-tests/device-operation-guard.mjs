import assert from 'node:assert/strict';import {pathToFileURL} from 'node:url';import {resolve} from 'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url);
const {guardDevicePorts}=await import(new URL('device-operation-guard.mjs',root));
let release,calls=0;const native={tag:'native',async approve(){assert.equal(this.tag,'native');calls++;return 'proof';}},authority={async listDevices(){return [];},async authenticate(){return {};}};const wallets={};
const guard=guardDevicePorts({native,authority,wallets});const api=guard.serialize({async host(){return new Promise(r=>release=r);},async unlink(){return guard.native.approve();},async shared(){return guard.authority.listDevices();}});
const pending=api.host();await assert.rejects(api.unlink(),/IN_PROGRESS/);await assert.rejects(api.shared(),/IN_PROGRESS/);assert.equal(calls,0);release('done');assert.equal(await pending,'done');assert.equal(await api.unlink(),'proof');
const old=native.approve;native.approve=async()=>{throw Error('wrong');};await assert.rejects(api.unlink(),/RECOMPOSITION/);native.approve=old;
// Changing an optional, previously absent method also requires explicit recomposition.
authority.listSharedDevices=async()=>[];await assert.rejects(api.shared(),/RECOMPOSITION/);delete authority.listSharedDevices;
assert.deepEqual(await api.shared(),[]);
let resolveRead;const provider={async listDevices(){return new Promise(r=>resolveRead=r);}};const second=guardDevicePorts({native:{},authority:provider,wallets:{}});const reading=second.authority.listDevices();provider.listDevices=async()=>[];resolveRead([]);await assert.rejects(reading,/RECOMPOSITION/);
// Failure clears admission; cancellation cannot free a still-running provider.
let finish;const controller=new AbortController();const third=guard.serialize({async wait({signal}){await new Promise(r=>finish=r);signal.throwIfAborted();},async next(){return 1;},async fail(){throw Error('failed');}});
const waiting=third.wait({signal:controller.signal});controller.abort();await assert.rejects(third.next(),/IN_PROGRESS/);finish();await assert.rejects(waiting);assert.equal(await third.next(),1);await assert.rejects(third.fail());assert.equal(await third.next(),1);
assert.throws(()=>guardDevicePorts({native:null,authority,wallets}));assert.ok(Object.isFrozen(guard.native));assert.ok(Object.isFrozen(api));
console.log('Unified admission: host/shared/unlink exclusion, bound native methods, provider pinning, optional-method substitution, mid-flight changes, failure release and cancellation retention passed.');
