// I_Mortal local identity continuity fixtures, never native authentication.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as inspection from '../src/model-content-inspection.mjs';
import {createBankrConversation} from '../src/bankr-conversation.mjs';
import {createBankrInterpreter} from '../src/bankr-chat.mjs';
import {softwareInspection} from './inspection-fixture.mjs';
const factories=[createBankrConversation,createBankrInterpreter];
const response=content=>({choices:[{message:{role:'assistant',content}}]});
const answer=factory=>response(factory===createBankrConversation?'Ordinary response':'{"action":"status"}');
const invoke=(factory,client,caller,read=()=>({available:true}))=>factory===createBankrConversation?client.respond(caller,'Status',{read}):client.propose(caller,'Status');
const denied=/^Error: AUTHENTICATED_NATIVE_SESSION_REQUIRED$/;

test('active or malformed caller identities deny before any callback',async()=>{
 for(const factory of factories){
  let touched=0,callbacks=0;
  const getter={sessionId:'s',get accountId(){touched++;return 'a';}};
  const proxy=new Proxy({accountId:'a',sessionId:'s'},{get(){touched++;return 'a';},getPrototypeOf(){touched++;return Object.prototype;}});
  const hidden={accountId:'a'};Object.defineProperty(hidden,'sessionId',{value:'s'});
  const client=factory({model:'fixture',inspectConnection:async encoded=>{callbacks++;return softwareInspection(encoded);},completeModel:async()=>{callbacks++;return answer(factory);}});
  for(const caller of [null,{},getter,proxy,hidden,{accountId:'a',sessionId:1},{accountId:'',sessionId:'s'}])await assert.rejects(invoke(factory,client,caller),denied);
  assert.equal(touched,0);assert.equal(callbacks,0);
 }
});

test('identity change during user inspection cannot reach model completion',async()=>{
 for(const factory of factories){
  const caller={accountId:'a',sessionId:'s'};let models=0;
  const client=factory({model:'fixture',inspectConnection:async encoded=>{caller.accountId='other';return softwareInspection(encoded);},completeModel:async()=>{models++;return answer(factory);}});
  await assert.rejects(invoke(factory,client,caller),denied);assert.equal(models,0);
 }
});

test('identity change during completion cannot reach model inspection or result',async()=>{
 for(const factory of factories){
  const caller={accountId:'a',sessionId:'s'};let inspected=0;
  const client=factory({model:'fixture',inspectConnection:async encoded=>{if(JSON.parse(encoded).surface==='model')inspected++;return softwareInspection(encoded);},completeModel:async()=>{caller.sessionId='other';return answer(factory);}});
  await assert.rejects(invoke(factory,client,caller),denied);assert.equal(inspected,0);
 }
});

test('identity change during a read clears history and stops further egress',async()=>{
 const caller={accountId:'a',sessionId:'s'};let requests=0;
 const client=createBankrConversation({model:'fixture',inspectConnection:softwareInspection,completeModel:async(_,wire)=>{
  requests++;
  if(requests===2)return {choices:[{message:{role:'assistant',content:null,tool_calls:[{type:'function',id:'one',function:{name:'agent_status',arguments:'{}'}}]}}]};
  if(requests===3)assert.equal(JSON.parse(wire).messages.length,2);
  return response('Ordinary response');
 }});
 await client.respond(caller,'Hello',{read(){throw Error('No read expected');}});
 await assert.rejects(client.respond(caller,'Status',{read(){caller.accountId='other';return {available:true};}}),denied);
 assert.equal(requests,2);caller.accountId='a';
 await client.respond(caller,'Fresh turn',{read(){throw Error('No read expected');}});assert.equal(requests,3);
});

test('standalone inspection does not invoke identity accessors and denies changes',async()=>{
 let touched=0,ports=0;
 await assert.rejects(inspection.inspectModelContent(async encoded=>{ports++;return softwareInspection(encoded);},{sessionId:'s',get accountId(){touched++;return 'a';}},'user','ordinary'),/^Error: PROTECTED_CONTENT_INSPECTION_REQUIRED$/);
 assert.equal(touched,0);assert.equal(ports,0);
 const caller={accountId:'a',sessionId:'s'};
 await assert.rejects(inspection.inspectModelContent(async encoded=>{caller.sessionId='other';return softwareInspection(encoded);},caller,'user','ordinary'),/^Error: PROTECTED_CONTENT_INSPECTION_REQUIRED$/);
});

test('valid callers keep opaque reference identity without reading private fields',async()=>{
 for(const factory of factories){
  let privateReads=0;const caller={accountId:'a',sessionId:'s',get privateMaterial(){privateReads++;throw Error('Must never read');}};
  const client=factory({model:'fixture',inspectConnection:async encoded=>{assert.deepEqual(JSON.parse(encoded).subject,{accountId:'a',sessionId:'s'});return softwareInspection(encoded);},completeModel:async actual=>{assert.equal(actual,caller);return answer(factory);}});
  await invoke(factory,client,caller);assert.equal(privateReads,0);
 }
});

test('observed caller changes close the local pin even after restoration',()=>{
 const caller={accountId:'a',sessionId:'s'},pin=inspection.pinModelCaller(caller);
 assert(Object.isFrozen(pin.subject));pin.current();caller.accountId='other';assert.throws(()=>pin.current(),denied);
 caller.accountId='a';assert.throws(()=>pin.current(),denied);
});

test('proposal completion accessors cannot execute before safe projection',async()=>{
 let getters=0;
 const client=createBankrInterpreter({model:'fixture',inspectConnection:softwareInspection,completeModel:async()=>({get choices(){getters++;return [{message:{content:'{"action":"status"}'}}];}})});
 await assert.rejects(client.propose({accountId:'a',sessionId:'s'},'Status'),/^Error: CHAT_DATA_UNAVAILABLE$/);assert.equal(getters,0);
});
