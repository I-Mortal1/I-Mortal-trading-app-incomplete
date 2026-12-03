import test from 'node:test';
import assert from 'node:assert/strict';
const root=process.env.IMORTAL_AGENT_SOURCE??new URL('../src/',import.meta.url).href;
const {TeeInferenceAccounts}=await import(new URL('tee-inference-accounts.mjs',root));
const caller={accountId:'a',agentId:'b',ownerDeviceId:'c',sessionId:'d'};
for(const operation of ['status','collect','publish'])for(const kind of ['valid','getter','hidden','symbol','proxy','private-container'])test(`${operation} gateway reply: ${kind}`,async()=>{
 let reads=0;
 const raw=operation==='status'?{providerId:'surplus',status:'connected',connected:true,accountKind:'seller',existingAccountAvailable:true,embeddedEnrollmentAvailable:false,canPublish:false,canEarn:false,canTrade:false}:operation==='collect'?{collected:true,draftPrepared:true,externalPublication:false,holdingId:'12345678-1234-1234-1234-123456789abc',sold:false}:{offerId:'offer-1',paid:false,providerId:'surplus',published:true,sold:false};
 let reply=raw;const field=operation==='status'?'status':operation==='collect'?'holdingId':'offerId';
 if(kind==='getter'){const v=raw[field];Object.defineProperty(raw,field,{enumerable:true,get(){reads++;return v;}});}
 if(kind==='hidden')Object.defineProperty(raw,'private_payload',{value:'SYNTHETIC_SECRET'});
 if(kind==='symbol')raw[Symbol('private')]='SYNTHETIC_SECRET';
 if(kind==='proxy')reply=new Proxy(raw,{ownKeys(){reads++;return Reflect.ownKeys(raw);}});
 if(kind==='private-container')raw.credentials={kty:'OKP',d:'SYNTHETIC_SECRET'};
 const gateway={verifyCurrentChannel:async()=>true,executeAccountOperation:async()=>reply,executeCollectionOperation:async()=>reply,executePublicationOperation:async()=>reply};
 const c=new TeeInferenceAccounts({authenticate:async()=>caller,gateway});
 const result=()=>operation==='status'?c.status('native',{providerId:'surplus'}):c[operation]('native','reference');
 if(kind==='valid'){const value=await result();assert.deepEqual(value,raw);assert.notEqual(value,raw);raw[field]='changed';assert.notEqual(value[field],raw[field]);}
 else await assert.rejects(result(),/^Error: TEE_PROTECTED_INFERENCE_REQUIRED$/);
 assert.equal(reads,0);
});
