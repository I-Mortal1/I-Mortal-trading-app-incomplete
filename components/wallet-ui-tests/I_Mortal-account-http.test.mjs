// I_Mortal public synthetic responses only; no actual networking or credentials.
import test from 'node:test';import assert from 'node:assert/strict';
import {fetchAccountJson} from '../account-authentication-host/wwwroot/account-http.mjs';
const denied=/ACCOUNT_REQUEST_FAILED/;
async function withFetch(fn,check){const previous=globalThis.fetch;globalThis.fetch=fn;try{await check();}finally{globalThis.fetch=previous;}}
test('I_Mortal bounded JSON reply preserves public status and payload',async()=>{
 await withFetch(async()=>new Response('{"public":true}',{headers:{'Content-Type':'application/json'}}),async()=>{const value=await fetchAccountJson('/public-fixture',{},100);assert.equal(value.status,200);assert.deepEqual(await value.json(),{public:true});});
});
test('I_Mortal stalled headers time out even when fetch ignores abort',async()=>{
 let signal;await withFetch(async(_,options)=>{signal=options.signal;return new Promise(()=>{});},async()=>{await assert.rejects(fetchAccountJson('/public-fixture',{},20),denied);assert.equal(signal.aborted,true);});
});
test('I_Mortal stalled body is timed out and cancelled',async()=>{
 let cancelled=false;const body=new ReadableStream({pull(){return new Promise(()=>{});},cancel(){cancelled=true;}});
 await withFetch(async()=>new Response(body,{headers:{'Content-Type':'application/json'}}),async()=>{await assert.rejects(fetchAccountJson('/public-fixture',{},20),denied);assert.equal(cancelled,true);});
});
test('I_Mortal oversized declared or streamed bodies deny',async()=>{
 for(const headers of [{'Content-Type':'application/json','Content-Length':'65537'},{'Content-Type':'application/json'}])await withFetch(async()=>new Response('x'.repeat(65537),{headers}),async()=>assert.rejects(fetchAccountJson('/public-fixture',{},100),denied));
});
test('I_Mortal invalid UTF8 or success HTML does not become account data',async()=>{
 for(const response of [new Response(new Uint8Array([255]),{headers:{'Content-Type':'application/json'}}),new Response('<html>public</html>')])await withFetch(async()=>response,async()=>assert.rejects(fetchAccountJson('/public-fixture',{},100),denied));
});
test('I_Mortal empty unauthorized and 204 remain usable public results',async()=>{
 for(const status of [401,204])await withFetch(async()=>new Response(null,{status}),async()=>{const response=await fetchAccountJson('/public-fixture',{},100);assert.equal(response.status,status);assert.equal(await response.json(),null);});
});
test('I_Mortal exhausted deadline denies before fetch',async()=>{
 let calls=0;await withFetch(async()=>{calls++;},async()=>{for(const value of [0,-1,Infinity,25001])await assert.rejects(fetchAccountJson('/public-fixture',{},value),denied);assert.equal(calls,0);});
});

test('I_Mortal rejected unread body is cancelled without awaiting cancellation',async()=>{
 let cancelled=false;const body=new ReadableStream({cancel(){cancelled=true;return new Promise(()=>{});}});
 await withFetch(async()=>new Response(body,{headers:{'Content-Length':'65537'}}),async()=>{await assert.rejects(fetchAccountJson('/public-fixture',{},100),denied);assert.equal(cancelled,true);});
});

test('I_Mortal empty-chunk stream cannot evade the response work budget',async()=>{
 let cancelled=false;const body=new ReadableStream({pull(c){c.enqueue(new Uint8Array());},cancel(){cancelled=true;}});
 await withFetch(async()=>new Response(body,{headers:{'Content-Type':'application/json'}}),async()=>{await assert.rejects(fetchAccountJson('/public-fixture',{},1000),denied);assert.equal(cancelled,true);});
});
