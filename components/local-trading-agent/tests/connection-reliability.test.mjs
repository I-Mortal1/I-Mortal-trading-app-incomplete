import test from 'node:test';import assert from 'node:assert/strict';
import {retryConnectionRead,connectionErrorCode} from '../src/connection-reliability.mjs';
test('transient reads retry with bounded backoff',async()=>{let calls=0;const delays=[];const value=await retryConnectionRead(async()=>{calls++;if(calls<3)throw Object.assign(Error('private details'),{name:'RequestTimeout'});return 'ok';},{wait:async delay=>delays.push(delay),random:()=>0});assert.equal(value,'ok');assert.deepEqual(delays,[300,600]);});
test('authentication failures are never retried or disclosed',async()=>{let calls=0;await assert.rejects(retryConnectionRead(async()=>{calls++;throw Object.assign(Error('api-secret'),{name:'AuthenticationError'});}));assert.equal(calls,1);assert.equal(connectionErrorCode({name:'AuthenticationError',message:'api-secret'}),'EXCHANGE_AUTHENTICATION_FAILED');assert.equal(connectionErrorCode(Error('api-secret')),'EXCHANGE_CONNECTION_FAILED');assert.equal(connectionErrorCode(Error('EXCHANGE_AUTHENTICATION_FAILED')),'EXCHANGE_AUTHENTICATION_FAILED');});
test('rate limits honor retry-after and stop on unknown or long windows',async()=>{let calls=0;const delays=[];await retryConnectionRead(async()=>{if(++calls===1)throw Object.assign(Error(),{name:'RateLimitExceeded',headers:{'Retry-After':'2'}});return true;},{wait:async delay=>delays.push(delay),random:()=>0});assert.deepEqual(delays,[2000]);for(const headers of [{},{'retry-after':'120'}]){let count=0;await assert.rejects(retryConnectionRead(async()=>{count++;throw Object.assign(Error(),{name:'RateLimitExceeded',headers});},{wait:async()=>assert.fail('must not retry')}));assert.equal(count,1);}});
test('connection read retry stops after three attempts',async()=>{let calls=0;await assert.rejects(retryConnectionRead(async()=>{calls++;throw Object.assign(Error(),{name:'NetworkError'});},{wait:async()=>{},random:()=>0}));assert.equal(calls,3);});

test('public error classification never evaluates changing or throwing accessors',()=>{
 let reads=0;const error={get message(){reads++;return reads===1?'EXCHANGE_CONNECTION_FAILED':'private provider detail';},get name(){throw Error('must not execute');}};
 assert.equal(connectionErrorCode(error),'EXCHANGE_CONNECTION_FAILED');assert.equal(reads,0);
 assert.equal(connectionErrorCode({message:'TRADING_GRANT_REVOKED',get name(){throw Error('must not execute');}}),'TRADING_GRANT_REVOKED');
});
test('public error classification rejects proxies without invoking traps',()=>{
 let traps=0;const proxy=new Proxy({}, {get(){traps++;throw Error('trap');},getOwnPropertyDescriptor(){traps++;throw Error('trap');},getPrototypeOf(){traps++;throw Error('trap');}});
 assert.equal(connectionErrorCode(proxy),'EXCHANGE_CONNECTION_FAILED');
 assert.equal(connectionErrorCode(Object.create(proxy)),'EXCHANGE_CONNECTION_FAILED');assert.equal(traps,0);
 const {proxy:revoked,revoke}=Proxy.revocable({},{});revoke();assert.equal(connectionErrorCode(revoked),'EXCHANGE_CONNECTION_FAILED');
});
test('public error classification preserves inherited SDK names and bounds prototype inspection',()=>{
 class AuthenticationError extends Error{};Object.defineProperty(AuthenticationError.prototype,'name',{value:'AuthenticationError'});
 assert.equal(connectionErrorCode(new AuthenticationError('private provider detail')),'EXCHANGE_AUTHENTICATION_FAILED');
 let error={name:'AuthenticationError'};for(let i=0;i<10;i++)error=Object.create(error);
 assert.equal(connectionErrorCode(error),'EXCHANGE_CONNECTION_FAILED');
 for(const value of [null,undefined,42,'AuthenticationError',{message:{toString(){throw Error('must not execute');}}}])assert.equal(connectionErrorCode(value),'EXCHANGE_CONNECTION_FAILED');
});

test('native handler contains hostile provider errors without disclosing or throwing',async()=>{
 const {createNativeTradingHandler}=await import('../src/native-bridge.mjs');let reads=0;
 const handler=createNativeTradingHandler({allowedOrigin:'https://wallet.example',nativeHost:{requestTradingAuthorization:async()=>null},service:{enroll:async()=>{throw {get message(){reads++;return reads===1?'EXCHANGE_CONNECTION_FAILED':'private provider detail';},get name(){throw Error('unexpected accessor');}};}}});
 const reply=await handler({sourceOrigin:'https://wallet.example',session:'native',message:{channel:'imortal.trading.v1',id:'11111111-1111-4111-8111-111111111111',method:'enroll',payload:{}}});
 assert.equal(reply.ok,false);assert.equal(reply.error,'EXCHANGE_CONNECTION_FAILED');assert.equal(reads,0);
});

test('retry classification never invokes error or header accessors and preserves original failures',async()=>{
 let invoked=0;
 for(const error of [
  {get name(){invoked++;throw Error('accessor');}},
  {name:'RateLimitExceeded',get headers(){invoked++;throw Error('accessor');}},
  {name:'RateLimitExceeded',headers:{get 'retry-after'(){invoked++;throw Error('accessor');}}},
  {name:'RateLimitExceeded',headers:{get(){invoked++;throw Error('method');}}},
  {name:'RateLimitExceeded',headers:{'retry-after':{toString(){invoked++;throw Error('coercion');}}}},
  new Proxy({},{get(){invoked++;throw Error('proxy');},getOwnPropertyDescriptor(){invoked++;throw Error('proxy');}})
 ]){
  let calls=0,caught=false;try{await retryConnectionRead(async()=>{calls++;throw error;},{wait:async()=>assert.fail('unexpected retry')});}catch(actual){caught=true;assert.equal(actual===error,true);}assert.equal(caught,true);assert.equal(calls,1);
 }
 assert.equal(invoked,0);
});
test('retry metadata supports built-in Headers and rejects oversized malformed or negative windows',async()=>{
 const delays=[];let calls=0;
 await retryConnectionRead(async()=>{if(++calls===1)throw {name:'RateLimitExceeded',headers:new Headers({'retry-after':'1.5'})};return true;},{wait:async delay=>delays.push(delay),random:()=>0});assert.deepEqual(delays,[1500]);
 for(const value of ['x'.repeat(129),'-1','Infinity','120','not a date',2]){
  const error={name:'RateLimitExceeded',headers:{'retry-after':value}};
  await assert.rejects(retryConnectionRead(async()=>{throw error;},{wait:async()=>assert.fail('unexpected retry')}),actual=>actual===error);
 }
});
