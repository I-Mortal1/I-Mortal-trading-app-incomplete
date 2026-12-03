import test from 'node:test';
import assert from 'node:assert/strict';
import {createAgentTradingHandler} from '../src/agent-trading-bridge.mjs';
import {publicReply} from '../src/public-native-reply.mjs';
const id='11111111-1111-4111-8111-111111111111';
test('public session completion denies before a bearer credential can be minted',async()=>{
 let calls=0;
 const handle=createAgentTradingHandler({allowedOrigin:'https://wallet.example',nativeHost:{requestTradingAuthorization:async()=>null},getSession:async()=>null,service:{completeTradingAgentSession:async()=>{calls++;return {tradingSession:'SYNTHETIC_NOT_A_REAL_SESSION',expiresAt:1000,scope:'trade-only',mode:'paper',appLoginAllowed:false};}}});
 const reply=await handle({message:{channel:'imortal.agent.v1',id,method:'trading-session-complete',payload:{challengeId:id,signature:'synthetic-public-proof'}}});
 assert.equal(calls,0);assert.equal(reply.ok,false);assert.equal(reply.error,'TRADING_AUTHORIZATION_REQUIRED');assert(!JSON.stringify(reply).includes('SYNTHETIC_NOT_A_REAL_SESSION'));
});
test('trading session credential field cannot enter a public reply',()=>{
 for(const field of ['tradingSession','providerTradingSession','provider_trading_session'])assert.throws(()=>publicReply({result:{[field]:'SYNTHETIC_NOT_A_REAL_SESSION'}}),/NATIVE_PUBLIC_REPLY_REQUIRED/);
});
test('recognized trading bearer format is rejected under an unrelated field',()=>{
 assert.throws(()=>publicReply({result:{note:'prefix trade_'+'0'.repeat(64)+' suffix'}}),/NATIVE_PUBLIC_REPLY_REQUIRED/);
});
test('public grant metadata and fingerprints remain usable',()=>{
 const value=publicReply({grantId:id,scope:'trade-only',appLoginAllowed:false,keyFingerprint:'a'.repeat(64)});
 assert.equal(value.grantId,id);assert.equal(value.keyFingerprint,'a'.repeat(64));
});
test('public handshake cannot allocate or disclose a grant challenge without the protected broker',async()=>{
 let calls=0;
 const handle=createAgentTradingHandler({allowedOrigin:'https://wallet.example',nativeHost:{requestTradingAuthorization:async()=>null},getSession:async()=>null,service:{beginTradingAgentSession:async()=>{calls++;return {challengeId:id,messageHex:'0x00',expiresAt:1000,scope:'trade-only',mode:'paper'};}}});
 const reply=await handle({message:{channel:'imortal.agent.v1',id,method:'trading-session-begin',payload:{grantId:id}}});
 assert.equal(calls,0);assert.equal(reply.ok,false);assert.equal(reply.error,'TRADING_AUTHORIZATION_REQUIRED');
});
