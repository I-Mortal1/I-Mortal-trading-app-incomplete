// I_Mortal synthetic provider credential fixtures; no live identity or network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createBankrModelBroker} from '../src/bankr-model-broker.mjs';
const key='bk_synthetic_fixture_not_a_real_credential';
const session=Object.freeze({publicFixture:true});
const request=content=>JSON.stringify({purpose:'conversation',model:'fixture',privacy:'private',messages:[{role:'system',content:'Public policy'},{role:'user',content}]});
const response=content=>({choices:[{message:{role:'assistant',content}}]});
const formats=[key,Buffer.from(key).toString('base64'),Buffer.from(key).toString('base64url'),Buffer.from(key).toString('hex'),Buffer.from(key).toString('hex').toUpperCase()];
function broker(fetchImpl,resolveCredential=async()=>key){return createBankrModelBroker({model:'fixture',authorizeSession:async value=>value===session,resolveCredential,fetchImpl});}
test('known credential and standard encodings cannot enter prompt or tool content',async()=>{
 for(const value of formats){let calls=0;const complete=broker(async()=>{calls++;return new Response('{}');});
  await assert.rejects(complete(session,request(value)),/^Error: MODEL_COMPLETION_REQUEST_INVALID$/);assert.equal(calls,0);}
});
test('successful provider credential echoes are withheld before model data return',async()=>{
 for(const value of formats){const complete=broker(async()=>new Response(JSON.stringify(response(value))));
  await assert.rejects(complete(session,request('Public status')),/^Error: BANKR_UNAVAILABLE$/);}
});
test('JSON escaped credential echoes are rejected after normalization',async()=>{
 const wire=JSON.stringify(response(key)).replaceAll('b','\\u0062');
 assert.ok(!wire.includes(key));
 await assert.rejects(broker(async()=>new Response(wire))(session,request('Public status')),/^Error: BANKR_UNAVAILABLE$/);
});
test('credential remains in fixed provider transport header and outside model body',async()=>{
 let count=0;
 const result=await broker(async(url,settings)=>{count++;assert.equal(url,'https://llm.bankr.bot/v1/chat/completions');
  assert.equal(settings.headers['X-API-Key'],key);assert.equal(settings.redirect,'error');
  assert.ok(!settings.body.includes(key));return new Response(JSON.stringify(response('Public status available')));
 })(session,request('Public status'));
 assert.equal(count,1);assert.equal(result.choices[0].message.content,'Public status available');
});
test('oversized credential is denied before network access',async()=>{
 let calls=0;const complete=broker(async()=>{calls++;},async()=>'bk_'+'x'.repeat(4096));
 await assert.rejects(complete(session,request('Public status')),/^Error: BANKR_CONFIGURATION_REQUIRED$/);assert.equal(calls,0);
});
test('metadata selectors and metadata tools cannot resolve a broker credential',async()=>{
 let credentials=0,network=0;
 const complete=broker(async()=>{network++;},async()=>{credentials++;return key;});
 for(const url of ['http://169.254.169.254/','http://metadata.google.internal/','http://[fd00:ec2::254]/']){
  const value=JSON.parse(request('Public status'));value.url=url;
  await assert.rejects(complete(session,JSON.stringify(value)),/^Error: MODEL_COMPLETION_REQUEST_INVALID$/);
  delete value.url;value.messages.push({role:'assistant',content:null,tool_calls:[{type:'function',id:'fixture',function:{name:'fetch_metadata',arguments:JSON.stringify({url})}}]});
  await assert.rejects(complete(session,JSON.stringify(value)),/^Error: MODEL_COMPLETION_REQUEST_INVALID$/);
 }
 assert.equal(credentials,0);assert.equal(network,0);
});
