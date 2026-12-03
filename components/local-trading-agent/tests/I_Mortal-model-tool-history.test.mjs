import test from 'node:test';
import assert from 'node:assert/strict';
import {TeeModelCompletion} from '../src/tee-model-completion.mjs';
import {createBankrModelBroker} from '../src/bankr-model-broker.mjs';
const system={role:'system',content:'Fixture policy'},user={role:'user',content:'Status'};
const proposal=(id='one')=>({role:'assistant',content:null,tool_calls:[{type:'function',id,function:{name:'agent_status',arguments:'{}'}}]});
const result=(id='one')=>({role:'tool',tool_call_id:id,content:'{"liveExecutionEnabled":false}'});
const histories=[['orphan',[system,user,result()]],['wrong reference',[system,user,proposal(),result('other')]],['missing result',[system,user,proposal()]],['duplicate result',[system,user,proposal(),result(),result()]],['interrupted batch',[system,user,proposal(),user,result()]],['reused ID',[system,user,proposal(),result(),proposal(),result()]]];
for(const [name,messages] of histories)test(`unbound tool history ${name} rejects before privileged callbacks`,async()=>{
 const wire=JSON.stringify({purpose:'conversation',model:'fixture',privacy:'private',messages});let calls=0;
 const client=new TeeModelCompletion({authenticate:async()=>{calls++;throw Error('unexpected');},gateway:{verifyCurrentChannel(){calls++;},executeModelCompletion(){calls++;}}});
 await assert.rejects(client.complete('fixture',wire),/^Error: PROTECTED_MODEL_COMPLETION_REQUIRED$/);assert.equal(calls,0);
 const broker=createBankrModelBroker({model:'fixture',authorizeSession:async()=>{calls++;return true;},resolveCredential:async()=>{calls++;return 'bk_synthetic_fixture_only';},fetchImpl:async()=>{calls++;}});
 await assert.rejects(broker('fixture',wire),/^Error: MODEL_COMPLETION_REQUEST_INVALID$/);assert.equal(calls,0);
});
test('complete public tool batch and ordinary next user turn remain valid',async()=>{
 const messages=[system,user,proposal(),result(),{role:'assistant',content:'Status available'},user];let fetches=0;
 const broker=createBankrModelBroker({model:'fixture',authorizeSession:async()=>true,resolveCredential:async()=> 'bk_synthetic_fixture_only',fetchImpl:async()=>{fetches++;return new Response(JSON.stringify({choices:[{message:{role:'assistant',content:'Available'}}]}));}});
 assert.equal((await broker('fixture',JSON.stringify({purpose:'conversation',model:'fixture',privacy:'private',messages}))).choices[0].message.content,'Available');assert.equal(fetches,1);
});

test('repeated provider tool ID cannot trigger a second public-data read',async()=>{
 const {createBankrConversation}=await import('./model-broker-fixture.mjs');
 const {softwareInspection}=await import('./inspection-fixture.mjs');let reads=0,egress=0;
 const chat=createBankrConversation({model:'fixture',inspectConnection:softwareInspection,resolveCredential:async()=> 'bk_synthetic_fixture_only',fetchImpl:async()=>{egress++;return new Response(JSON.stringify({choices:[{message:proposal()}]}));}});
 await assert.rejects(chat.respond({accountId:'a',sessionId:'s'},'Status',{read:async()=>{reads++;return {liveExecutionEnabled:false};}}),/^Error: CHAT_PLAN_INVALID$/);
 assert.equal(reads,1);assert.equal(egress,2);
});
