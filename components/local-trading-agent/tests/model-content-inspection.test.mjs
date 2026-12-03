import test from 'node:test';import assert from 'node:assert/strict';
import {inspectModelContent} from '../src/model-content-inspection.mjs';
import {createBankrConversation} from './model-broker-fixture.mjs';
import {softwareInspection} from './inspection-fixture.mjs';
import {performance} from 'node:perf_hooks';
import {createHash} from 'node:crypto';
const caller={accountId:'a',sessionId:'s'};

const receipt=encoded=>({protocol:JSON.parse(encoded).protocol,packetDigest:createHash('sha256').update(encoded).digest('hex'),accepted:true,expiresAt:110000});

test('wall rollback during protected inspection invalidates its receipt',async t=>{
 let wall=100000;
 t.mock.method(Date,'now',()=>wall);t.mock.method(performance,'now',()=>100);
 await assert.rejects(inspectModelContent(async encoded=>{wall--;return receipt(encoded);},caller,'tool','ordinary metadata'),/^Error: PROTECTED_CONTENT_INSPECTION_REQUIRED$/);
});

test('elapsed deadline and invalid or backward monotonic observations deny',async t=>{
 for(const [wallDelta,tickAfter] of [[0,99],[0,5100],[0,5101],[5000,101],[0,NaN],[0,Infinity]]){
  let wall=100000,tick=100;
  t.mock.method(Date,'now',()=>wall);t.mock.method(performance,'now',()=>tick);
  await assert.rejects(inspectModelContent(async encoded=>{wall+=wallDelta;tick=tickAfter;return receipt(encoded);},caller,'tool','ordinary metadata'),/^Error: PROTECTED_CONTENT_INSPECTION_REQUIRED$/);
  t.mock.restoreAll();
 }
});

test('invalid initial inspection clocks deny before protected port use',async t=>{
 for(const [wall,tick] of [[NaN,100],[-1,100],[100000,NaN],[100000,-1]]){
  let calls=0;t.mock.method(Date,'now',()=>wall);t.mock.method(performance,'now',()=>tick);
  await assert.rejects(inspectModelContent(async encoded=>{calls++;return receipt(encoded);},caller,'tool','ordinary metadata'),/^Error: PROTECTED_CONTENT_INSPECTION_REQUIRED$/);
  assert.equal(calls,0);t.mock.restoreAll();
 }
});

test('bounded inspection receipt remains usable within both local clock limits',async t=>{
 let wall=100000,tick=100;t.mock.method(Date,'now',()=>wall);t.mock.method(performance,'now',()=>tick);
 await inspectModelContent(async encoded=>{wall+=100;tick+=100;return receipt(encoded);},caller,'tool','ordinary metadata');
});
test('missing protected port blocks before credentials or provider access',async()=>{
 let calls=0;const chat=createBankrConversation({resolveCredential(){calls++;},model:'fixture',fetchImpl(){calls++;}});
 await assert.rejects(chat.respond(caller,'hello',{read(){}}),/PROTECTED_CONTENT_INSPECTION_REQUIRED/);assert.equal(calls,0);
});
test('user model and tool content require exact packet acceptance',async()=>{
 for(const kind of ['user','model','tool'])await inspectModelContent(softwareInspection,caller,kind,{name:'ordinary data'});
});
test('wrong packet digest expired receipt and unknown verdict deny',async()=>{
 for(const mutation of [{packetDigest:'0'.repeat(64)},{accepted:false},{expiresAt:Date.now()-1},{expiresAt:Date.now()+60000},{extra:true}])
  await assert.rejects(inspectModelContent(async p=>({...await softwareInspection(p),...mutation}),caller,'tool',{symbol:'ETH'}),/PROTECTED_CONTENT_INSPECTION_REQUIRED/);
});
test('scope and nonce prevent cross-session reuse',async()=>{
 let result;await inspectModelContent(async p=>result=await softwareInspection(p),caller,'tool','data');
 await assert.rejects(inspectModelContent(async()=>result,{...caller,sessionId:'other'},'tool','data'),/PROTECTED_CONTENT_INSPECTION_REQUIRED/);
});
test('secret-bearing values cannot reach the protected scan port',async()=>{
 let calls=0;await assert.rejects(inspectModelContent(async()=>{calls++;},caller,'tool','password=fixture-secret'),/PROTECTED_CONTENT_INSPECTION_REQUIRED/);assert.equal(calls,0);
});
test('tool inspection denial stops additional model egress',async()=>{
 let calls=0;const chat=createBankrConversation({model:'fixture',resolveCredential:async()=>'bk_fixture_not_real_key',
  inspectConnection:async p=>{if(JSON.parse(p).surface==='tool')throw Error('PRIVATE DETAIL');return softwareInspection(p);},
  fetchImpl:async()=>{calls++;return new Response(JSON.stringify({choices:[{message:{role:'assistant',tool_calls:[{type:'function',id:'one',function:{name:'agent_status',arguments:'{}'}}]}}]}));}});
 await assert.rejects(chat.respond(caller,'status',{read:async()=>({connected:true})}),/^Error: PROTECTED_CONTENT_INSPECTION_REQUIRED$/);assert.equal(calls,1);
});
test('authentication capabilities never become available through inspection',async()=>{
 const chat=createBankrConversation({model:'fixture',resolveCredential:async()=>'bk_fixture_not_real_key',inspectConnection:softwareInspection,
 fetchImpl:async()=>new Response(JSON.stringify({choices:[{message:{role:'assistant',tool_calls:[{type:'function',id:'one',function:{name:'register',arguments:'{}'}}]}}]}))});
 // The credential broker now rejects unsupported tools before conversation inspection.
 await assert.rejects(chat.respond(caller,'hello',{read(){throw Error('must not call');}}),/^Error: BANKR_UNAVAILABLE$/);
});
test('unknown source and unauthenticated subject deny',async()=>{
 await assert.rejects(inspectModelContent(softwareInspection,caller,'signin','secret'),/PROTECTED_CONTENT_INSPECTION_REQUIRED/);
 await assert.rejects(inspectModelContent(softwareInspection,{},'tool','data'),/PROTECTED_CONTENT_INSPECTION_REQUIRED/);
});
