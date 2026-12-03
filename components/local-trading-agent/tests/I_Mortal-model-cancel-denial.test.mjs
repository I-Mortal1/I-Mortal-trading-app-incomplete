import test from 'node:test';
import assert from 'node:assert/strict';
import {validateModelCalls} from '../src/llm-auth-boundary.mjs';
import {createBankrConversation} from './model-broker-fixture.mjs';
import {softwareInspection} from './inspection-fixture.mjs';
for(const name of ['cancel','cancel_order','cancelOrder','shell','read_file'])test(`model capability ${name} rejects without a data read`,async()=>{
 const tool={type:'function',id:'one',function:{name,arguments:'{}'}};let reads=0,egress=0;
 assert.throws(()=>validateModelCalls([tool]),/^Error: CHAT_PLAN_INVALID$/);
 const chat=createBankrConversation({model:'fixture',inspectConnection:softwareInspection,resolveCredential:async()=> 'bk_synthetic_fixture_only',fetchImpl:async()=>{egress++;return new Response(JSON.stringify({choices:[{message:{role:'assistant',content:null,tool_calls:[tool]}}]}));}});
 await assert.rejects(chat.respond({accountId:'a',sessionId:'s'},'Status',{read:async()=>{reads++;}}),/^Error: BANKR_UNAVAILABLE$/);assert.equal(reads,0);assert.equal(egress,1);
});
