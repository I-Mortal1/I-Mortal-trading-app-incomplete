import test from 'node:test';
import assert from 'node:assert/strict';
import {createCoinbaseCodeExchange,CoinbaseOAuthFlow} from '../src/coinbase-oauth.mjs';
test('I_Mortal denies legacy exchange before configuration getters',()=>{
 let reads=0;const options=new Proxy({}, {get(){reads++;throw Error('PUBLIC_GETTER_TRAP');}});
 assert.throws(()=>createCoinbaseCodeExchange(options),/TEE_PROTECTED_EXECUTION_REQUIRED/);assert.equal(reads,0);
});
test('I_Mortal denies exchange without fallback on missing options',()=>{
 assert.throws(()=>createCoinbaseCodeExchange(),/TEE_PROTECTED_EXECUTION_REQUIRED/);
});
test('I_Mortal denies callback completion before caller or callback inspection',async()=>{
 let calls=0;const flow=new CoinbaseOAuthFlow({clientId:'public-client',redirectUri:'https://example.invalid/callback',exchangeCode:async()=>{calls++;throw Error('UNEXPECTED_CALLBACK');}});
 const trap=new Proxy({}, {get(){calls++;throw Error('PUBLIC_GETTER_TRAP');}});
 await assert.rejects(flow.complete(trap,trap),/TEE_PROTECTED_EXECUTION_REQUIRED/);assert.equal(calls,0);
});
