import test from 'node:test';import assert from 'node:assert/strict';
const {TeeInferenceAccounts}=await import(new URL('tee-inference-accounts.mjs',process.env.IMORTAL_AGENT_SOURCE??new URL('../src/',import.meta.url).href));
const caller={accountId:'a',agentId:'b',ownerDeviceId:'c',sessionId:'d'};
for(const action of ['status','collect','publish'])for(const phase of ['authentication','verification','operation','getter'])test(`${action} pins gateway during ${phase}`,async()=>{
 const method={status:'executeAccountOperation',collect:'executeCollectionOperation',publish:'executePublicationOperation'}[action];let calls=0,replacements=0,reads=0,auth=0;
 const reply=action==='status'?{providerId:'surplus',status:'connected',connected:true,accountKind:'seller',existingAccountAvailable:true,embeddedEnrollmentAvailable:false,canPublish:false,canEarn:false,canTrade:false}:action==='collect'?{collected:true,draftPrepared:true,externalPublication:false,holdingId:'12345678-1234-1234-1234-123456789abc',sold:false}:{offerId:'offer',paid:false,providerId:'surplus',published:true,sold:false};
 const swap=()=>{gateway[method]=async()=>{replacements++;return reply;};};
 const gateway={async verifyCurrentChannel(){assert.equal(this,gateway);if(phase==='verification')swap();return true;},async [method](){assert.equal(this,gateway);calls++;if(phase==='operation')swap();return reply;}};
 if(phase==='getter')Object.defineProperty(gateway,method,{get(){reads++;return async()=>reply;}});
 const c=new TeeInferenceAccounts({authenticate:async()=>{auth++;if(phase==='authentication')swap();return caller;},gateway});
 await assert.rejects(action==='status'?c.status('native',{providerId:'surplus'}):c[action]('native','reference'),/^Error: TEE_PROTECTED_INFERENCE_REQUIRED$/);
 assert.equal(replacements,0);assert.equal(reads,0);assert.equal(calls,phase==='operation'?1:0);if(phase==='getter')assert.equal(auth,0);
});
