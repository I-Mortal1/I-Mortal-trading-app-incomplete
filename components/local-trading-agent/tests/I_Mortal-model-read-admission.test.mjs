import test from 'node:test';
import assert from 'node:assert/strict';
import {validateReadTool} from '../src/bankr-conversation.mjs';
import {createBankrConversation} from './model-broker-fixture.mjs';
import {softwareInspection} from './inspection-fixture.mjs';
const id='11111111-1111-4111-8111-111111111111';
const call=(name,args,identity)=>({type:'function',id:identity,function:{name,arguments:JSON.stringify(args)}});
for(const connectionId of ['-'.repeat(36),'a'.repeat(36),'a'.repeat(8)+'-'+'a'.repeat(27)])test(`malformed connection ID ${connectionId} rejects before account read`,async()=>{
 assert.throws(()=>validateReadTool('trade_status',{connectionId,orderId:'order'}),/^Error: CHAT_PLAN_INVALID$/);
});
test('invalid second tool prevents every read in the proposed batch',async()=>{
 let reads=0,egress=0;
 const chat=createBankrConversation({model:'fixture',inspectConnection:softwareInspection,resolveCredential:async()=> 'bk_synthetic_fixture_only',fetchImpl:async()=>{egress++;return new Response(JSON.stringify({choices:[{message:{role:'assistant',content:null,tool_calls:[call('agent_status',{},'first'),call('trade_status',{connectionId:'-'.repeat(36),orderId:'order'},'second')]}}]}));}});
 await assert.rejects(chat.respond({accountId:'a',sessionId:'s'},'Status',{read:async()=>{reads++;return {liveExecutionEnabled:false};}}),/^Error: CHAT_PLAN_INVALID$/);assert.equal(reads,0);assert.equal(egress,1);
});
test('valid scoped order read remains functional and arguments are immutable',async()=>{
 let reads=0,egress=0;
 const chat=createBankrConversation({model:'fixture',inspectConnection:softwareInspection,resolveCredential:async()=> 'bk_synthetic_fixture_only',fetchImpl:async()=>new Response(JSON.stringify({choices:[{message:egress++===0?{role:'assistant',content:null,tool_calls:[call('trade_status',{connectionId:id,orderId:'order'},'first')]}:{role:'assistant',content:'Order status available'}}]}))});
 const result=await chat.respond({accountId:'a',sessionId:'s'},'Status',{read:async(name,args)=>{reads++;assert.equal(name,'trade_status');assert.equal(args.connectionId,id);assert.ok(Object.isFrozen(args));assert.throws(()=>{args.connectionId='changed';},TypeError);return {status:'open'};}});
 assert.equal(result.hasExecutionAuthority,false);assert.equal(reads,1);assert.equal(egress,2);
});
test('active objects cannot run during read argument validation',()=>{
 let touched=0;const getter={get connectionId(){touched++;return id;},orderId:'order'};
 const proxy=new Proxy({},{getPrototypeOf(){touched++;throw Error('must not run');}});
 for(const value of [getter,proxy])assert.throws(()=>validateReadTool('trade_status',value),/^Error: CHAT_PLAN_INVALID$/);assert.equal(touched,0);
});
