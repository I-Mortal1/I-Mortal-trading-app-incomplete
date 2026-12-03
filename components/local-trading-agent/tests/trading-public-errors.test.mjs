import test from 'node:test';
import assert from 'node:assert/strict';
import {tradingReplyEnvelope} from '../../account-authentication-host/wwwroot/trading-reply-envelope.mjs';
import {publicTradingReply} from '../src/public-native-reply.mjs';
import {tradingPublicErrorCodes,isTradingPublicError} from '../../account-authentication-host/wwwroot/trading-public-errors.mjs';
import {readFile} from 'node:fs/promises';
const id='11111111-1111-4111-8111-111111111111';
const reply=error=>({channel:'imortal.trading.v1',id,ok:false,error});
test('arbitrary uppercase diagnostic is not a public reply code',()=>{
 assert.equal(tradingReplyEnvelope(reply('UNREVIEWED_PROVIDER_DIAGNOSTIC'),'imortal.trading.v1',id),null);
});
test('shared worker cannot emit arbitrary uppercase diagnostics',()=>{
 assert.throws(()=>publicTradingReply(reply('UNREVIEWED_PROVIDER_DIAGNOSTIC'),'imortal.trading.v1',id),/NATIVE_PUBLIC_REPLY_REQUIRED/);
});
test('known protected-channel failure remains a fixed public reply',()=>{
 assert.equal(publicTradingReply(reply('NATIVE_HOST_INTEGRATION_REQUIRED'),'imortal.trading.v1',id).error,'NATIVE_HOST_INTEGRATION_REQUIRED');
});
test('catalog is immutable and never coerces object or proxy values',()=>{
 let calls=0;const value=new Proxy({},{get(){calls++;throw Error('active');}});
 assert.equal(isTradingPublicError(value),false);assert.equal(isTradingPublicError({toString(){calls++;return 'NATIVE_HOST_INTEGRATION_REQUIRED';}}),false);
 assert.equal(calls,0);assert(Object.isFrozen(tradingPublicErrorCodes));assert.equal(new Set(tradingPublicErrorCodes).size,tradingPublicErrorCodes.length);
 assert(tradingPublicErrorCodes.length>100);assert.throws(()=>tradingPublicErrorCodes.push('UNREVIEWED_PROVIDER_DIAGNOSTIC'));
 for(const code of tradingPublicErrorCodes)assert.equal(publicTradingReply(reply(code),'imortal.trading.v1',id).error,code);
});
test('all native codebooks exactly match the canonical public source',async()=>{
 for(const relative of ['windows-device-host/NativeWorker.cs','linux-device-host/host.py','android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt','apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift']){
  const text=await readFile(new URL('../../'+relative,import.meta.url),'utf8');
  const block=text.split('I_Mortal public error catalog BEGIN')[1].split('I_Mortal public error catalog END')[0];
  const codes=[...block.matchAll(/"([A-Z][A-Z0-9_]*)"/g)].map(match=>match[1]);
  assert.deepEqual(codes,tradingPublicErrorCodes,relative);
 }
});
test('current browser messages and fixed provider mappings remain covered',async()=>{
 const ui=await readFile(new URL('../../account-authentication-host/wwwroot/native-trading-bridge.mjs',import.meta.url),'utf8');
 const block=ui.split('export const connectionMessages=Object.freeze({')[1].split('\n});')[0];
 for(const match of block.matchAll(/^\s*['"]?([A-Z][A-Z0-9_]*)['"]?\s*:/gm))assert(isTradingPublicError(match[1]),match[1]);
 const source=await readFile(new URL('../src/connection-reliability.mjs',import.meta.url),'utf8');
 const known=source.match(/const known=new Set\((\[.*?\])\);/s)[1];
 for(const match of known.matchAll(/'([A-Z][A-Z0-9_]*)'/g))assert(isTradingPublicError(match[1]),match[1]);
});
test('browser rejects unknown diagnostic without rendering it or retrying',async()=>{
 const previous=globalThis.window;let listener,sends=0,code='UNREVIEWED_PROVIDER_DIAGNOSTIC';
 globalThis.window={addEventListener(){},chrome:{webview:{addEventListener(_name,fn){listener=fn;},postMessage(message){sends++;queueMicrotask(()=>listener({data:{channel:message.channel,id:message.id,ok:false,error:code}}));}}}};
 try{
  const bridge=await import('../../account-authentication-host/wwwroot/native-trading-bridge.mjs?I_Mortal_public_errors_test');
  await assert.rejects(bridge.nativeTradingRequest('status',{}),error=>error.code==='TEE_PROTECTED_EXECUTION_UNCERTAIN'&&!error.message.includes('UNREVIEWED_PROVIDER_DIAGNOSTIC'));
  assert.equal(sends,1);
  code='NATIVE_PUBLIC_REPLY_REQUIRED';
  await assert.rejects(bridge.nativeTradingRequest('status',{}),error=>error.code==='NATIVE_PUBLIC_REPLY_REQUIRED'&&error.message.includes('Check transaction history'));
  assert.equal(sends,2);
 }finally{if(previous===undefined)delete globalThis.window;else globalThis.window=previous;}
});
