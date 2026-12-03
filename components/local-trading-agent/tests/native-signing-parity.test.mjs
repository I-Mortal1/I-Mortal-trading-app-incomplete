import test from 'node:test';import assert from 'node:assert/strict';import {readFile} from 'node:fs/promises';
import {allowsNativeSigningRequest,nativeSigningRoute} from '../src/native-signing-route-policy.mjs';
import {createNativeTradingHandler} from '../src/native-bridge.mjs';
const vectors=JSON.parse(await readFile(new URL('./signing-route-vectors.json',import.meta.url)));
test('shared native signing route vectors apply to desktop worker policy',()=>{assert.equal(vectors.cases.length,73);for(const row of vectors.cases){assert.equal(allowsNativeSigningRequest(row.method,row.payload),row.allowed,row.name);assert.equal(nativeSigningRoute(row.method)??null,row.route,row.name);}});
test('desktop bridge rejects signing-route overrides before authenticated services run',async()=>{
 let calls=0;const invoke=async()=>{calls++;return {prepared:true};};
 const service={prepareChatTransaction:invoke,executeChatTransaction:invoke,startChatAgent:invoke,startExistingChatAgent:invoke};
 const handle=createNativeTradingHandler({service,nativeHost:{requestTradingAuthorization:async()=>{throw Error('not signing authority');}},allowedOrigin:'https://wallet.example'});
 for(const row of vectors.cases.filter(v=>!v.allowed)){
  const reply=await handle({sourceOrigin:'https://wallet.example',session:'native-session',message:{channel:'imortal.trading.v1',id:'11111111-1111-4111-8111-111111111111',method:row.method,payload:row.payload}});
  assert(reply===null||reply.ok===false,row.name);
 }
 assert.equal(calls,0);
});
