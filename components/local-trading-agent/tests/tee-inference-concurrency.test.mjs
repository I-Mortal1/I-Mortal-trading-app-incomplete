import test from 'node:test';import assert from 'node:assert/strict';
const {TeeInferenceAccounts}=await import(new URL('tee-inference-accounts.mjs',process.env.IMORTAL_AGENT_SOURCE??new URL('../src/',import.meta.url).href));
const base={accountId:'a',agentId:'b',ownerDeviceId:'c',sessionId:'d'};
const response=()=>({providerId:'surplus',status:'connected',connected:true,accountKind:'seller',existingAccountAvailable:true,embeddedEnrollmentAvailable:false,canPublish:false,canEarn:false,canTrade:false});
function fixture(reference=false){let release,entered,calls=0,fail=false;const gate=new Promise(r=>release=r),ready=new Promise(r=>entered=r);const callers={one:base,session:{...base,sessionId:'e'},account:{...base,accountId:'other'},device:{...base,ownerDeviceId:'other'}};
 const execute=async(c,cmd)=>{if(++calls===1){entered();await gate;}if(fail)throw Error('SYNTHETIC_PROVIDER_DETAIL');return reference?{collected:true,draftPrepared:true,externalPublication:false,holdingId:'12345678-1234-1234-1234-123456789abc',sold:false}:response();};
 const gateway={verifyCurrentChannel:async()=>true,executeAccountOperation:execute,executeCollectionOperation:execute};const api=new TeeInferenceAccounts({authenticate:async s=>callers[s],gateway});
 return{api,ready,release,setFail(v){fail=v;},get calls(){return calls;},invoke(s='one',ref='output:1'){return reference?api.collect(s,ref):api.connect(s,{providerId:'surplus',consent:true});}};
}
for(const reference of [false,true])for(const scope of ['session','account','device'])test(`${reference?'collection':'account'} lock isolates ${scope}`,async()=>{
 const f=fixture(reference);const pending=f.invoke();await f.ready;
 try{if(scope==='session'){await assert.rejects(f.invoke(scope),/^Error: INFERENCE_ACCOUNT_BUSY$/);assert.equal(f.calls,1);}else{await f.invoke(scope);assert.equal(f.calls,2);}}
 finally{f.release();await pending;}
 await f.invoke();assert.equal(f.calls,scope==='session'?2:3);
});
for(const reference of [false,true])test(`${reference?'collection':'account'} failure releases the operation lock`,async()=>{
 const f=fixture(reference);f.setFail(true);const pending=f.invoke();await f.ready;f.release();await assert.rejects(pending,/TEE_PROTECTED/);f.setFail(false);await f.invoke();assert.equal(f.calls,2);
});
test('distinct collection references may proceed independently',async()=>{const f=fixture(true);const pending=f.invoke();await f.ready;try{await f.invoke('one','output:2');assert.equal(f.calls,2);}finally{f.release();await pending;}});
