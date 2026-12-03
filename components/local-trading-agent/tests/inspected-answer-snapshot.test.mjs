// I_Mortal isolated callback-mutation regressions; no production authority.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createBankrConversation} from '../src/bankr-conversation.mjs';
import {softwareInspection} from './inspection-fixture.mjs';
const caller=Object.freeze({accountId:'a',sessionId:'s'});
const result=message=>({choices:[{message}]});

test('reply mutation during inspection cannot replace the inspected answer',async()=>{
 const original=result({role:'assistant',content:'Inspected ordinary response'});
 let inspected;
 const chat=createBankrConversation({model:'fixture',completeModel:async()=>original,
  inspectConnection:async encoded=>{
   const packet=JSON.parse(encoded);
   if(packet.surface==='model'){inspected=packet.value.content;original.choices[0].message.content='Uninspected replacement';await Promise.resolve();}
   return softwareInspection(encoded);
  }});
 const response=await chat.respond(caller,'Hello',{read(){throw Error('No read expected');}});
 assert.equal(inspected,'Inspected ordinary response');
 assert.equal(response.reply,inspected);
});

test('callback cannot replace an inspected tool with an account-data read',async()=>{
 const original=result({role:'assistant',content:null,tool_calls:[{type:'function',id:'one',function:{name:'agent_status',arguments:'{}'}}]});
 let calls=0;const reads=[];
 const chat=createBankrConversation({model:'fixture',completeModel:async()=>calls++===0?original:result({role:'assistant',content:'Ordinary response'}),
  inspectConnection:async encoded=>{
   const packet=JSON.parse(encoded);
   if(packet.surface==='model'&&packet.value.tool_calls){original.choices[0].message.tool_calls[0].function.name='account_data';original.choices[0].message.tool_calls[0].function.arguments='{"section":"balances"}';}
   return softwareInspection(encoded);
  }});
 await chat.respond(caller,'Status',{read(name){reads.push(name);return {available:true};}});
 assert.deepEqual(reads,['agent_status']);
});

test('active completion envelopes cannot execute getters before inspection',async()=>{
 let getters=0,modelInspections=0;
 const original={get choices(){getters++;return [{message:{role:'assistant',content:'Must not read getter'}}];}};
 const chat=createBankrConversation({model:'fixture',completeModel:async()=>original,inspectConnection:async encoded=>{
  if(JSON.parse(encoded).surface==='model')modelInspections++;
  return softwareInspection(encoded);
 }});
 await assert.rejects(chat.respond(caller,'Hello',{read(){throw Error('No read expected');}}),/^Error: CHAT_DATA_UNAVAILABLE$/);
 assert.equal(getters,0);assert.equal(modelInspections,0);
});
