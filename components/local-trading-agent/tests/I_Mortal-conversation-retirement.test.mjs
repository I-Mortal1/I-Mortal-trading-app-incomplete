// I_Mortal public model/read fixtures only. No provider credentials or signing.
import test from 'node:test';
import assert from 'node:assert/strict';
import {performance} from 'node:perf_hooks';
import {createBankrConversation} from '../src/bankr-conversation.mjs';
import {softwareInspection} from './inspection-fixture.mjs';
const caller=Object.freeze({accountId:'public-account',sessionId:'public-session'});
const answer=content=>({choices:[{message:{role:'assistant',content}}]});
function fixture(t,completeModel){
 let wall=100000,tick=100;t.mock.method(Date,'now',()=>wall);t.mock.method(performance,'now',()=>tick);
 const chat=createBankrConversation({model:'public-fixture',inspectConnection:softwareInspection,completeModel});
 return {chat,setWall:value=>{wall=value;},setTick:value=>{tick=value;},respond:()=>chat.respond(caller,'Show public status',{read:async()=>({available:true})})};
}
test('I_Mortal ordinary public conversation retains non-executing response behavior',async t=>{
 const f=fixture(t,async()=>answer('Public answer'));const result=await f.respond();assert.equal(result.reply,'Public answer');assert.equal(result.hasExecutionAuthority,false);
});
test('I_Mortal model phase elapsed limit rejects despite frozen wall time',async t=>{
 const f=fixture(t,async()=>{f.setTick(30100);return answer('Late public answer');});await assert.rejects(f.respond(),/^Error: CHAT_DATA_UNAVAILABLE$/);
});
test('I_Mortal turn elapsed limit rejects despite frozen wall time',async t=>{
 const f=fixture(t,async()=>{f.setTick(90100);return answer('Late public answer');});await assert.rejects(f.respond(),/^Error: BANKR_UNAVAILABLE$/);
});
test('I_Mortal conversation wall rollback denies result publication',async t=>{
 const f=fixture(t,async()=>{f.setWall(99999);return answer('Public answer');});await assert.rejects(f.respond(),/^Error: BANKR_UNAVAILABLE$/);
});
for(const tick of [NaN,Infinity,99])test(`I_Mortal conversation invalid or regressed monotonic time ${tick} denies`,async t=>{
 const f=fixture(t,async()=>{f.setTick(tick);return answer('Public answer');});await assert.rejects(f.respond(),/^Error: BANKR_UNAVAILABLE$/);
});
test('I_Mortal expired read result becomes unavailable rather than model data',async t=>{
 let rounds=0;const f=fixture(t,async(_,wire)=>{
  if(rounds++===0)return {choices:[{message:{role:'assistant',content:null,tool_calls:[{type:'function',id:'public-call',function:{name:'agent_status',arguments:'{}'}}]}}]};
  assert.equal(JSON.parse(JSON.parse(wire).messages.at(-1).content).available,false);return answer('Verified data unavailable');
 });
 const result=await f.chat.respond(caller,'Show public status',{read:async()=>{f.setTick(15100);return {available:true};}});
 assert.equal(result.evidence[0].data.available,false);assert.equal(rounds,2);
});
test('I_Mortal timed-out turn retires and a late provider cannot update history',async t=>{
 t.mock.timers.enable({apis:['setTimeout']});let entered,release,rounds=0;const ready=new Promise(r=>entered=r),pending=new Promise(r=>release=r);
 const f=fixture(t,async(_,wire)=>{
  const messages=JSON.parse(wire).messages;
  if(rounds++===0){entered();return pending;}
  assert.equal(messages.length,rounds===2?2:4);assert.ok(!JSON.stringify(messages).includes('Late obsolete answer'));return answer('Current public answer');
 });
 const first=f.respond();await ready;t.mock.timers.tick(30001);await assert.rejects(first,/^Error: CHAT_DATA_UNAVAILABLE$/);
 assert.equal((await f.respond()).reply,'Current public answer');release(answer('Late obsolete answer'));await Promise.resolve();await Promise.resolve();await Promise.resolve();assert.equal((await f.respond()).reply,'Current public answer');
});
