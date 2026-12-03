// I_Mortal synthetic CSRF labels only; no credentials or signing keys.
import test from 'node:test';import assert from 'node:assert/strict';
import {createAccountCsrfCache} from '../account-authentication-host/wwwroot/account-csrf.mjs';
test('I_Mortal concurrent checks share one token initialization',async()=>{
 const cache=createAccountCsrfCache();let calls=0,release;const load=()=>{calls++;return new Promise(r=>release=r);};
 const a=cache.get(load),b=cache.get(load);await Promise.resolve();assert.equal(calls,1);release('public-token-one');const [x,y]=await Promise.all([a,b]);assert.equal(x,y);assert.equal(x.value,'public-token-one');assert(Object.isFrozen(x));
});
test('I_Mortal cached token avoids extra initialization',async()=>{
 const cache=createAccountCsrfCache();const first=await cache.get(()=> 'public-token-one');assert.equal(await cache.get(()=>{throw Error('UNEXPECTED_LOAD');}),first);
});
test('I_Mortal failed initialization permits explicit fresh attempt',async()=>{
 const cache=createAccountCsrfCache();await assert.rejects(cache.get(()=>{throw Error('PUBLIC_FAILURE');}));assert.equal((await cache.get(()=> 'public-token-two')).value,'public-token-two');
});
test('I_Mortal invalid token data never enters the cache',async()=>{
 for(const value of [null,{},1,'','x'.repeat(8193),'public\nheader']){
  const cache=createAccountCsrfCache();await assert.rejects(cache.get(()=>value),/ACCOUNT_REQUEST_FAILED/);assert.equal((await cache.get(()=> 'public-token-one')).value,'public-token-one');
 }
});
test('I_Mortal stale rejection cannot erase a newer generation even with identical token text',async()=>{
 const cache=createAccountCsrfCache();const old=await cache.get(()=> 'public-token-one');cache.invalidate(old);const fresh=await cache.get(()=> 'public-token-one');assert.notEqual(old,fresh);cache.invalidate(old);cache.invalidate({value:fresh.value});assert.equal(await cache.get(()=>{throw Error('UNEXPECTED_LOAD');}),fresh);
});
test('I_Mortal current rejection requires fresh retrieval without replay',async()=>{
 const cache=createAccountCsrfCache();let calls=0;const old=await cache.get(()=> 'public-token-one');cache.invalidate(old);assert.equal(calls,0);assert.equal((await cache.get(()=>{calls++;return 'public-token-two';})).value,'public-token-two');assert.equal(calls,1);
});
