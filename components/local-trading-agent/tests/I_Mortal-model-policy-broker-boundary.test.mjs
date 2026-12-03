import test from 'node:test';
import assert from 'node:assert/strict';
import {createBankrModelBroker} from '../src/bankr-model-broker.mjs';
import {conversationTools} from '../src/I_Mortal-model-tool-definitions.mjs';

const fields=['policy','policies','internalPolicy','policyDocument','policyContents','policySource','policySnapshot'];
const initial=()=>[{role:'system',content:'Public diagnostic assistant.'},{role:'user',content:'Show public market data.'}];
const call=args=>({role:'assistant',content:null,tool_calls:[{type:'function',id:'public-call',function:{name:'agent_status',arguments:JSON.stringify(args)}}]});
function fixture(){
 const calls={authorize:0,credential:0,provider:0};
 const complete=createBankrModelBroker({model:'public-diagnostic-model',privacy:'private',
  authorizeSession:async()=>{calls.authorize++;return false;},
  resolveCredential:async()=>{calls.credential++;throw Error('UNEXPECTED_CREDENTIAL_CALLBACK');},
  fetchImpl:async()=>{calls.provider++;throw Error('UNEXPECTED_PROVIDER_CALLBACK');}});
 return {calls,run:messages=>complete(null,JSON.stringify({purpose:'conversation',model:'public-diagnostic-model',privacy:'private',messages}))};
}
test('policy-bearing tool history denies before authentication and privileged callbacks',async()=>{
 const f=fixture();for(const field of fields)await assert.rejects(f.run([...initial(),call({}),{role:'tool',tool_call_id:'public-call',content:JSON.stringify({[field]:{rule:'PUBLIC_DUMMY'}})}]),/^Error: MODEL_COMPLETION_REQUEST_INVALID$/);
 assert.deepEqual(f.calls,{authorize:0,credential:0,provider:0});
});
test('policy-bearing model tool arguments deny before privileged callbacks',async()=>{
 const f=fixture();for(const field of fields)await assert.rejects(f.run([...initial(),call({[field]:'PUBLIC_DUMMY'})]),/^Error: MODEL_COMPLETION_REQUEST_INVALID$/);
 assert.deepEqual(f.calls,{authorize:0,credential:0,provider:0});
});
test('orphan public tool history cannot reach privileged callbacks',async()=>{
 const f=fixture();await assert.rejects(f.run([...initial(),{role:'tool',tool_call_id:'public-orphan',content:'{}'}]),/^Error: MODEL_COMPLETION_REQUEST_INVALID$/);
 assert.deepEqual(f.calls,{authorize:0,credential:0,provider:0});
});
test('ordinary public input reaches authentication without bypassing its denial',async()=>{
 const f=fixture();await assert.rejects(f.run(initial()),/^Error: AUTHENTICATED_NATIVE_SESSION_REQUIRED$/);
 assert.deepEqual(f.calls,{authorize:1,credential:0,provider:0});
});
test('public tool definitions stay frozen with no execution tool added',()=>{
 const visit=value=>{if(value&&typeof value==='object'){assert(Object.isFrozen(value));for(const child of Object.values(value))visit(child);}};
 visit(conversationTools);assert.deepEqual(conversationTools.map(t=>t.function.name),['agent_status','account_data','trade_status','market_search','market_history','prepare_agent','prepare_transaction']);
});
