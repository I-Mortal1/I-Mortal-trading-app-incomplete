import test from 'node:test';
import assert from 'node:assert/strict';
import {createWorkerDispatcher} from '../src/native-worker.mjs';
import {createNativeTradingHandler} from '../src/native-bridge.mjs';
import {createAgentTradingHandler} from '../src/agent-trading-bridge.mjs';
import {allowsNativeSigningRequest} from '../src/native-signing-route-policy.mjs';
const id='abcdefab-1234-4123-8123-abcdefabcdef';
const aliases=[...['\n','\r','\r\n','\t',' ','\u2028','\u2029'].map(tail=>id+tail),'{'+id+'}','urn:uuid:'+id,id.replaceAll('-',''),'a'.repeat(36)];
const nativeHost={requestTradingAuthorization:async()=>null};
test('worker correlation IDs reject aliases before release/session hooks',async()=>{
 let calls=0;const dispatch=createWorkerDispatcher({allowedOrigin:'https://wallet.example',service:{status:async()=>({})},nativeHost,getSession:async()=>{calls++;return 'native';},verifyReleaseCurrent:async()=>{calls++;return true;}});
 for(const value of aliases)assert.equal(await dispatch({sourceOrigin:'https://wallet.example',message:{channel:'imortal.trading.v1',id:value,method:'status'}}),null);
 assert.equal(calls,0);
});
test('direct native bridge rejects non-UUID and trailing correlation aliases',async()=>{
 let calls=0;const dispatch=createNativeTradingHandler({allowedOrigin:'https://wallet.example',service:{status:async()=>{calls++;return {};}},nativeHost});
 for(const value of aliases)assert.equal(await dispatch({sourceOrigin:'https://wallet.example',session:'native',message:{channel:'imortal.trading.v1',id:value,method:'status'}}),null);
 assert.equal(calls,0);
});
test('agent correlation aliases cannot reach session lookup',async()=>{
 let calls=0;const dispatch=createAgentTradingHandler({allowedOrigin:'https://wallet.example',service:{status:async()=>({})},nativeHost,getSession:async()=>{calls++;return 'native';}});
 for(const value of aliases)assert.equal(await dispatch({message:{channel:'imortal.agent.v1',id:value,method:'status'}}),null);
 assert.equal(calls,0);
});
test('agent grant aliases cannot reach grant service',async()=>{
 let calls=0;const dispatch=createAgentTradingHandler({allowedOrigin:'https://wallet.example',service:{beginTradingAgentSession:async()=>{calls++;return {};}},nativeHost,getSession:async()=>null});
 for(const value of aliases){const reply=await dispatch({message:{channel:'imortal.agent.v1',id,method:'trading-session-begin',payload:{grantId:value}}});assert.equal(reply.ok,false);}
 assert.equal(calls,0);
});
test('manual execution and agent connection UUIDs reject every alias',()=>{
 for(const value of aliases){assert.equal(allowsNativeSigningRequest('chat-transaction-execute',{requestId:value}),false);assert.equal(allowsNativeSigningRequest('agent-start',{connectionId:value}),false);}
});
test('canonical upper and lower case UUIDs preserve routing compatibility',()=>{
 for(const value of [id,id.toUpperCase()])assert(allowsNativeSigningRequest('chat-transaction-execute',{requestId:value}));
});
