// No providers are contacted; getters must never execute.
import assert from 'node:assert/strict';import{pathToFileURL}from'node:url';import{resolve}from'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url),{guardDevicePorts}=await import(new URL('device-operation-guard.mjs',root)),{createProtectedDeviceLinking}=await import(new URL('protected-device-linking.mjs',root));
let cases=0;
for(const inherited of [false,true]){
 let getters=0;const owner={};Object.defineProperty(owner,'approve',{get(){getters++;return async()=>true;}});const native=inherited?Object.create(owner):owner;
 assert.throws(()=>guardDevicePorts({native,authority:{},wallets:{}}),/DATA_METHOD_REQUIRED/);assert.equal(getters,0);cases++;
}
{
 let getters=0;const native={};Object.defineProperty(native,'approve',{get(){getters++;return async()=>true;}});
 assert.throws(()=>createProtectedDeviceLinking({native,authority:{},wallets:{}}),/DATA_METHOD_REQUIRED/);assert.equal(getters,0);cases++;
}
{
 let calls=0;class Native{async approve(){assert.equal(this.tag,'bound');calls++;return true;}}const native=new Native();native.tag='bound';
 const g=guardDevicePorts({native,authority:{},wallets:{}});assert.equal(await g.native.approve(),true);assert.equal(calls,1);cases++;
}
for(const change of ['accessor','owner','prototype','optional-accessor']){
 let calls=0,getters=0;const fn=async()=>{calls++;return true;},proto={approve:fn},native=Object.create(proto),g=guardDevicePorts({native,authority:{},wallets:{}});
 if(change==='accessor')Object.defineProperty(proto,'approve',{get(){getters++;return fn;}});
 if(change==='owner')native.approve=fn;
 if(change==='prototype')Object.setPrototypeOf(native,{approve:fn});
 if(change==='optional-accessor')Object.defineProperty(native,'prepareHostPairing',{get(){getters++;return undefined;}});
 await assert.rejects(g.native.approve(),/DATA_METHOD_REQUIRED|RECOMPOSITION_REQUIRED/);assert.equal(calls,0);assert.equal(getters,0);cases++;
}
{
 let done,getters=0;const native={async approve(){return new Promise(r=>done=r);}},g=guardDevicePorts({native,authority:{},wallets:{}}),pending=g.native.approve();
 Object.defineProperty(native,'approve',{get(){getters++;return async()=>true;}});done(true);
 await assert.rejects(pending,/DATA_METHOD_REQUIRED/);assert.equal(getters,0);cases++;
}
console.log(`Passed ${cases} native method-slot getter rejection, inherited data-method and prototype pinning cases. No real provider/key operations.`);
