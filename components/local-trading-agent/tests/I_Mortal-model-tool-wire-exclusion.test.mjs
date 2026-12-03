import test from 'node:test';
import assert from 'node:assert/strict';
import {createBankrModelBroker} from '../src/bankr-model-broker.mjs';
const session=Object.freeze({});
const wire=content=>JSON.stringify({purpose:'conversation',model:'fixture',privacy:'private',messages:[{role:'system',content:'Public assistant instructions'},{role:'user',content:'Market status'},{role:'assistant',content:null,tool_calls:[{type:'function',id:'one',function:{name:'market_search',arguments:'{}'}}]},{role:'tool',tool_call_id:'one',content}]});
for(const platform of ['windows','linux','android','ios','macos','browser']){
 test(`I_Mortal ${platform} tool wire rejects private fields before credential resolution`,async()=>{
  let calls=0;const broker=createBankrModelBroker({model:'fixture',authorizeSession:async()=>true,resolveCredential(){calls++;throw Error('UNEXPECTED');},fetchImpl(){calls++;throw Error('UNEXPECTED');}});
  for(const field of ['privatePolicy','policyRules','providerThresholdShare','secretShareBytes','deviceKeyExport','providerApiKey','environment'])await assert.rejects(broker(session,wire(JSON.stringify({result:{[field]:'PUBLIC_TEST_CANARY'}}))),/^Error: MODEL_COMPLETION_REQUEST_INVALID$/);
  for(const content of ['{"available":true,"available":false}',' {"available":true}','not-json'])await assert.rejects(broker(session,wire(content)),/^Error: MODEL_COMPLETION_REQUEST_INVALID$/);
  assert.equal(calls,0);
 });
 test(`I_Mortal ${platform} assistant arguments and non-user history cannot bypass egress checks`,async()=>{
  let calls=0;const broker=createBankrModelBroker({model:'fixture',authorizeSession:async()=>true,resolveCredential(){calls++;throw Error('UNEXPECTED');},fetchImpl(){calls++;throw Error('UNEXPECTED');}});
  for(const field of ['privatePolicy','thresholdShare','environment','providerApiKey']){
   const request=JSON.parse(wire('{"available":true}'));request.messages[2].tool_calls[0].function.arguments=JSON.stringify({[field]:'PUBLIC_TEST_CANARY'});
   await assert.rejects(broker(session,JSON.stringify(request)),/^Error: MODEL_COMPLETION_REQUEST_INVALID$/);
  }
  for(const index of [0,2]){
   const request=JSON.parse(wire('{"available":true}'));request.messages[index].content='password=PUBLIC_TEST_CANARY';
   await assert.rejects(broker(session,JSON.stringify(request)),/^Error: MODEL_COMPLETION_REQUEST_INVALID$/);
  }
  assert.equal(calls,0);
 });
 test(`I_Mortal ${platform} public market tool wire retains permitted data`,async()=>{
  let seen;const content=JSON.stringify({price:12,network:'public-network',policyDigest:'public-digest'});
  const broker=createBankrModelBroker({model:'fixture',authorizeSession:async()=>true,resolveCredential:async()=>'bk_public_test_fixture',fetchImpl:async(url,options)=>{seen=JSON.parse(options.body);return new Response(JSON.stringify({choices:[{message:{role:'assistant',content:'Market available'}}]}));}});
  assert.equal((await broker(session,wire(content))).choices[0].message.content,'Market available');assert.equal(seen.messages.at(-1).content,content);
 });
}
