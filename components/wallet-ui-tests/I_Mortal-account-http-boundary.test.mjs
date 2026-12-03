// I_Mortal public synthetic transport tests; no real credentials or networking.
import test from 'node:test';import assert from 'node:assert/strict';
import {fetchAccountJson} from '../account-authentication-host/wwwroot/account-http.mjs';
async function withFetch(fn,check){const previous=globalThis.fetch;globalThis.fetch=fn;try{await check();}finally{globalThis.fetch=previous;}}
const reply=()=>new Response('{"public":true}',{headers:{'Content-Type':'application/json'}});
test('I_Mortal shared helper enforces origin, redirect and privacy settings',async()=>{
 await withFetch(async(path,options)=>{
  assert.equal(path,'/public-fixture');
  for(const [name,value]of Object.entries({mode:'same-origin',credentials:'same-origin',redirect:'error',cache:'no-store',referrerPolicy:'no-referrer'}))assert.equal(options[name],value);
  assert(options.signal instanceof AbortSignal);return reply();
 },async()=>assert.deepEqual(await(await fetchAccountJson('/public-fixture',{},1000)).json(),{public:true}));
});
test('I_Mortal caller cannot override protected transport settings',async()=>{
 const signal=new AbortController().signal;
 await withFetch(async(_,options)=>{
  assert.equal(options.mode,'same-origin');assert.equal(options.credentials,'same-origin');assert.equal(options.redirect,'error');
  assert.equal(options.cache,'no-store');assert.equal(options.referrerPolicy,'no-referrer');assert.notEqual(options.signal,signal);
  assert.equal(options.method,'POST');assert.equal(options.body,'PUBLIC_TEST_BODY');return reply();
 },async()=>assert.equal((await fetchAccountJson('/public-fixture',{mode:'no-cors',credentials:'include',redirect:'follow',cache:'force-cache',referrerPolicy:'unsafe-url',signal,method:'POST',body:'PUBLIC_TEST_BODY'},1000)).status,200));
});
test('I_Mortal redirected and opaque responses are rejected and cancelled',async()=>{
 for(const attributes of [{redirected:true},{type:'opaque'},{type:'opaqueredirect'}]){
  let cancelled=false;const response=reply();
  for(const[name,value]of Object.entries(attributes))Object.defineProperty(response,name,{value});
  response.body.cancel=()=>{cancelled=true;return Promise.resolve();};
  await withFetch(async()=>response,async()=>{await assert.rejects(fetchAccountJson('/public-fixture',{},1000),/ACCOUNT_REQUEST_FAILED/);assert.equal(cancelled,true);});
 }
});
test('I_Mortal JSON media type is exact and parameters remain supported',async()=>{
 for(const type of ['application/jsonp','application/json-malicious'])await withFetch(async()=>new Response('{"public":true}',{headers:{'Content-Type':type}}),async()=>assert.rejects(fetchAccountJson('/public-fixture',{},1000),/ACCOUNT_REQUEST_FAILED/));
 for(const type of ['application/json','application/json; charset=utf-8','APPLICATION/JSON'])await withFetch(async()=>new Response('{"public":true}',{headers:{'Content-Type':type}}),async()=>assert.deepEqual(await(await fetchAccountJson('/public-fixture',{},1000)).json(),{public:true}));
});
