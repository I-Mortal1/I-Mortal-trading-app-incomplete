// I_Mortal unsigned public fixtures: inert ledger, no disk/key/provider access.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {ModelCompletionLedger} from '../src/model-completion-ledger.mjs';
import {createModelCompletionReceiver} from '../src/model-completion-receiver.mjs';
const denied=/^Error: PROTECTED_MODEL_COMPLETION_REQUIRED$/;
const caller=Object.freeze({accountId:'account',agentId:'agent',ownerDeviceId:'device',sessionId:'session'});
const session=Object.freeze({fixture:true});
const request=JSON.stringify({purpose:'conversation',model:'fixture',privacy:'private',messages:[{role:'system',content:'Public policy'},{role:'user',content:'Public question'}]});
const command=JSON.stringify({protocol:'imortal-model-completion-command-v1',requestId:'11111111-1111-1111-1111-111111111111',requestDigest:createHash('sha256').update(request).digest('hex'),request});
function fixture(t,overrides={}){
 let wall=100000,tick=100,providerCalls=0;const states=[];
 t.mock.method(Date,'now',()=>wall);t.mock.method(performance,'now',()=>tick);
 const ledger=Object.create(ModelCompletionLedger.prototype);
 ledger.reserve=()=>Object.freeze({publicFixture:true});ledger.finish=(_,state)=>states.push(state);
 const options={model:'fixture',ledger,policy:{maxRequestsPerDay:10,maxCostMicrousd:1,dailyCostLimitMicrousd:10,maxConcurrentRequests:1},
  authenticatePeer:async()=>({caller,session}),verifyCurrentChannel:async()=>true,
  inspectConnection:async(_,wire)=>({protocol:'imortal-model-receiver-inspection-v1',accepted:true,packetDigest:createHash('sha256').update(wire).digest('hex'),expiresAt:wall+20000}),
  completeModel:async()=>{providerCalls++;return {choices:[{message:{role:'assistant',content:'Public result'}}]};},...overrides};
 return {options,states,setWall:value=>{wall=value;},setTick:value=>{tick=value;},get calls(){return providerCalls;},receive:()=>createModelCompletionReceiver(options)(Object.freeze({fixture:true}),command)};
}
test('I_Mortal finite stable clocks preserve an ordinary public completion',async t=>{
 const f=fixture(t);assert.equal((await f.receive()).data.choices[0].message.content,'Public result');assert.deepEqual(f.states,['completed']);assert.equal(f.calls,1);
});
test('ill-formed Unicode caller identifiers deny before reservation and inspection',async t=>{
 const f=fixture(t);
 let reserved=0,inspected=0;
 f.options.authenticatePeer=async()=>({caller:{...caller,agentId:'\ud800'},session});
 f.options.ledger.reserve=()=>{reserved++;};
 f.options.inspectConnection=async()=>{inspected++;};
 await assert.rejects(f.receive(),denied);
 assert.equal(reserved,0);
 assert.equal(inspected,0);
 assert.equal(f.calls,0);
});
test('oversized command strings deny before parsing or peer authentication',async t=>{
 const f=fixture(t);
 let authentications=0;
 f.options.authenticatePeer=async()=>{authentications++;return {caller,session};};
 const receive=createModelCompletionReceiver(f.options),peer=Object.freeze({fixture:true});
 const oversized=[command+' '.repeat(400001-command.length),command.replace('Public question','\u2603'.repeat(134000))];
 const parse=t.mock.method(JSON,'parse',JSON.parse);
 for(const encoded of oversized){
  assert.ok(Buffer.byteLength(encoded)>400000);
  await assert.rejects(receive(peer,encoded),denied);
 }
 assert.equal(parse.mock.callCount(),0);
 assert.equal(authentications,0);
 assert.deepEqual(f.states,[]);
});
test('receiver inspection preserves larger UTF-8 requests and uses the same peer for both surfaces',async t=>{
 const f=fixture(t),peer=Object.freeze({fixture:true}),surfaces=[];
 const payload=JSON.parse(request);
 payload.messages[1].content='\u2603'.repeat(12000);
 const largeRequest=JSON.stringify(payload),requestDigest=createHash('sha256').update(largeRequest).digest('hex');
 const largeCommand=JSON.stringify({...JSON.parse(command),request:largeRequest,requestDigest});
 const inspect=f.options.inspectConnection;
 f.options.inspectConnection=async(actualPeer,wire)=>{
  assert.equal(actualPeer,peer);
  const packet=JSON.parse(wire);
  assert.equal(packet.requestDigest,requestDigest);
  surfaces.push(packet.surface);
  if(packet.surface==='request'){
   assert.ok(Buffer.byteLength(wire)>32768);
   assert.equal(packet.content,largeRequest);
  }
  return inspect(actualPeer,wire);
 };
 await createModelCompletionReceiver(f.options)(peer,largeCommand);
 assert.deepEqual(surfaces,['request','response']);
 assert.deepEqual(f.states,['completed']);
});
test('I_Mortal frozen wall time cannot extend the local elapsed deadline',async t=>{
 const f=fixture(t);f.options.authenticatePeer=async()=>{f.setTick(25100);return {caller,session};};
 await assert.rejects(f.receive(),denied);assert.equal(f.calls,0);assert.deepEqual(f.states,[]);
});
test('receipt for a different request envelope denies before provider dispatch',async t=>{
 const f=fixture(t),inspect=f.options.inspectConnection;
 f.options.inspectConnection=(peer,wire)=>inspect(peer,wire+' ');
 await assert.rejects(f.receive(),denied);
 assert.equal(f.calls,0);
 assert.deepEqual(f.states,['denied']);
});
test('proposal response inspection receives at most 32 KiB of UTF-8 JSON',async t=>{
 const f=fixture(t),payload={...JSON.parse(request),purpose:'proposal'};
 const proposal=JSON.stringify(payload);
 const proposalCommand=JSON.stringify({...JSON.parse(command),request:proposal,requestDigest:createHash('sha256').update(proposal).digest('hex')});
 const reply=content=>({choices:[{message:{role:'assistant',content}}]});
 const available=32768-Buffer.byteLength(JSON.stringify(reply('')));
 const content='\u2603'.repeat(Math.floor(available/3))+'x'.repeat(available%3);
 let result=reply(content);
 f.options.completeModel=async()=>result;
 const inspect=f.options.inspectConnection,responseSizes=[];
 f.options.inspectConnection=async(peer,wire)=>{
  const packet=JSON.parse(wire);
  if(packet.surface==='response')responseSizes.push(Buffer.byteLength(packet.content));
  return inspect(peer,wire);
 };
 const receive=createModelCompletionReceiver(f.options),peer=Object.freeze({fixture:true});
 await receive(peer,proposalCommand);
 result=reply(content+'x');
 await assert.rejects(receive(peer,proposalCommand),denied);
 assert.deepEqual(responseSizes,[32768]);
 assert.deepEqual(f.states,['completed','uncertain']);
});
test('reusing the request receipt for the response withholds the result',async t=>{
 const f=fixture(t),inspect=f.options.inspectConnection;
 let requestReceipt;
 f.options.inspectConnection=async(peer,wire)=>{
  if(JSON.parse(wire).surface==='request')requestReceipt=await inspect(peer,wire);
  return requestReceipt;
 };
 await assert.rejects(f.receive(),denied);
 assert.equal(f.calls,1);
 assert.deepEqual(f.states,['uncertain']);
});
test('I_Mortal wall-clock rollback during authorization is denied',async t=>{
 const f=fixture(t);f.options.verifyCurrentChannel=async()=>{f.setWall(99999);return true;};await assert.rejects(f.receive(),denied);assert.equal(f.calls,0);
});
for(const value of [NaN,Infinity,-1,99])test(`I_Mortal invalid or regressed monotonic observation ${value} denies`,async t=>{
 const f=fixture(t);f.options.authenticatePeer=async()=>{f.setTick(value);return {caller,session};};await assert.rejects(f.receive(),denied);assert.equal(f.calls,0);
});
test('I_Mortal scanner elapsed time cannot extend a short receipt with frozen wall time',async t=>{
 const f=fixture(t);f.options.inspectConnection=async(_,wire)=>{f.setTick(1200);return {protocol:'imortal-model-receiver-inspection-v1',accepted:true,packetDigest:createHash('sha256').update(wire).digest('hex'),expiresAt:101000};};
 await assert.rejects(f.receive(),denied);assert.equal(f.calls,0);assert.deepEqual(f.states,['denied']);
});
test('I_Mortal provider result after receipt elapsed expiry is withheld and uncertain',async t=>{
 const f=fixture(t);f.options.completeModel=async()=>{f.setTick(20200);return {choices:[{message:{role:'assistant',content:'Late public result'}}]};};
 await assert.rejects(f.receive(),denied);assert.deepEqual(f.states,['uncertain']);
});
test('I_Mortal captured current authorization retires after successful completion',async t=>{
 const f=fixture(t);let current;f.options.completeModel=async(_,__,check)=>{current=check;return {choices:[{message:{role:'assistant',content:'Public result'}}]};};
 await f.receive();await assert.rejects(current(),denied);assert.deepEqual(f.states,['completed']);
});
