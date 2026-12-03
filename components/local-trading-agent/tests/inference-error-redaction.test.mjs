import test from 'node:test';
import assert from 'node:assert/strict';
const {InferenceAccountConnections}=await import(process.env.IMORTAL_INFERENCE_MODULE??'../src/inference-accounts.mjs');
for(const kind of ['data','unknown','getter','changing','inherited','proxy','string','null'])test(`inference exception normalization: ${kind}`,async()=>{
 let reads=0;
 const code='VERIFIED_REGISTERED_DEVICE_REQUIRED',sentinel='SYNTHETIC_PRIVATE_DIAGNOSTIC';
 const failures={data:Error(code),unknown:Error(sentinel),getter:Object.defineProperty({},'message',{get(){reads++;throw Error(sentinel);}}),changing:Object.defineProperty({},'message',{get(){return ++reads===1?code:sentinel;}}),inherited:Object.create({message:code}),proxy:new Proxy({},{getOwnPropertyDescriptor(){throw Error(sentinel);}}),string:sentinel,null:null};
 const storage=Object.fromEntries(['load','reserve','save','uncertain','disconnect','bindSigner'].map(k=>[k,async()=>null]));
 const c=new InferenceAccountConnections({authenticate:async()=>{throw failures[kind];},storage,nativeHost:{}});
 await assert.rejects(c.status('synthetic-session',{providerId:'surplus'}),e=>{assert.equal(e.message,kind==='data'?code:'INFERENCE_ACCOUNT_UNAVAILABLE');assert(!String(e).includes(sentinel));return true;});
 assert.equal(reads,0);
});
