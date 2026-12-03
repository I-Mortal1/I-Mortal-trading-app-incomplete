import test from 'node:test';
import assert from 'node:assert/strict';
import {performance} from 'node:perf_hooks';
import {TeeModelCompletion} from '../src/tee-model-completion.mjs';
const caller=Object.freeze({accountId:'account',agentId:'agent',ownerDeviceId:'device',sessionId:'session'});
const wire=JSON.stringify({purpose:'conversation',model:'fixture',privacy:'private',messages:[{role:'system',content:'Fixture policy'},{role:'user',content:'Status'}]});
const denied=/^Error: PROTECTED_MODEL_COMPLETION_REQUIRED$/;
function fixture(t){
 let wall=100000,tick=100,calls=0,auth=0;
 t.mock.method(Date,'now',()=>wall);t.mock.method(performance,'now',()=>tick);
 const options={authenticate:async()=>{auth++;return caller;},gateway:{verifyCurrentChannel:async()=>true,executeModelCompletion:async(identity,command)=>{calls++;return {protocol:'imortal-model-completion-result-v1',caller:identity,requestId:command.requestId,requestDigest:command.requestDigest,data:{choices:[{message:{role:'assistant',content:'Public result'}}]}};}}};
 return {options,setWall:v=>wall=v,setTick:v=>tick=v,get calls(){return calls;},get auth(){return auth;},complete:()=>new TeeModelCompletion(options).complete('fixture',wire)};
}
test('stable finite clocks allow public result and retire captured authorization',async t=>{
 const f=fixture(t);let captured;const execute=f.options.gateway.executeModelCompletion;
 f.options.gateway.executeModelCompletion=async(a,c,{authorize})=>{captured=authorize;return execute(a,c);};
 assert.equal((await f.complete()).choices[0].message.content,'Public result');await assert.rejects(captured(),denied);
});
test('frozen wall time cannot extend completion during authentication',async t=>{
 const f=fixture(t);f.options.authenticate=async()=>{f.setTick(30100);return caller;};await assert.rejects(f.complete(),denied);assert.equal(f.calls,0);
});
test('late provider result is withheld even before timer callback runs',async t=>{
 const f=fixture(t),execute=f.options.gateway.executeModelCompletion;
 f.options.gateway.executeModelCompletion=async(...args)=>{const result=await execute(...args);f.setTick(30100);return result;};await assert.rejects(f.complete(),denied);assert.equal(f.calls,1);
});
for(const value of [NaN,Infinity,-1,99])test(`invalid or regressed elapsed clock ${value} denies before egress`,async t=>{
 const f=fixture(t);f.options.authenticate=async()=>{f.setTick(value);return caller;};await assert.rejects(f.complete(),denied);assert.equal(f.calls,0);
});
test('wall rollback and wall deadline fail closed',async t=>{
 for(const value of [99999,130000]){const f=fixture(t);f.options.gateway.verifyCurrentChannel=async()=>{f.setWall(value);return true;};await assert.rejects(f.complete(),denied);assert.equal(f.calls,0);t.mock.restoreAll();}
});
