// Operator-only real Node/native integration fixture; never a product loader.
import {createConnection} from 'node:net';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {createModelReceiverNativeDriver} from '../src/model-receiver-native-driver.mjs';
import {createModelReceiverLeaseBridge} from '../src/model-receiver-lease-bridge.mjs';
const {createModelReceiverPrincipalBinding}=await import(process.argv[4]==='source'?'../src/model-receiver-principal-binding.mjs':process.argv[4]);
const [name,index]=process.argv.slice(2),testCase=Number(index);
const timer=setTimeout(()=>process.exit(91),12000);
const socket=createConnection({path:'\0'+name});socket.on('error',()=>{});
let live=testCase!==9,credentials=0,egress=0;
try{
 await new Promise((resolve,reject)=>{
  const readable=()=>{const value=socket.read(1);if(value){socket.removeListener('readable',readable);assert.equal(value[0],82);resolve();}};
  socket.on('readable',readable);socket.once('end',()=>reject(Error('FIXTURE_BOOTSTRAP_ENDED')));socket.once('error',reject);
 });
 const requestId='07070707-0707-0707-0707-070707070707';
 const request=JSON.stringify({model:'fixture',privacy:'private',purpose:'conversation',messages:[{role:'system',content:'Fixture policy'},{role:'user',content:'Fixture request'}]});
 const requestDigest=createHash('sha256').update(request).digest('hex');
 const command={protocol:'imortal-model-completion-command-v1',request,requestDigest,requestId};
 const scope={protocol:'imortal-model-channel-admission-v1',wireSha256:createHash('sha256').update(JSON.stringify(command)).digest('hex'),requestId};
 if(testCase===8)scope.wireSha256='06'.repeat(32);
 const driver=createModelReceiverNativeDriver({input:socket,output:socket,scope,channelBinding:(testCase===15?'0e':'0d').repeat(32),clock:()=>1001000,transportCurrent:async()=>live});
 let binding;
 const bridge=createModelReceiverLeaseBridge({...driver,admitNative:async c=>{const result=await driver.admitNative(c);binding=result.binding;return result;}});
 const service=createModelReceiverPrincipalBinding({bridge,model:'fixture',privacy:'private',clock:()=>1001000,
  resolveCredential:async(principal,context,current)=>{
   credentials++;assert(Object.isFrozen(principal));assert(Object.isFrozen(context));
   assert.deepEqual(principal,{accountId:'account',agentId:'agent',ownerDeviceId:'device',sessionId:'session'});
   assert.equal(context.requestDigest,requestDigest);assert.equal(context.requestId,requestId);assert.equal(context.provider,'bankr');
   await current();if(testCase===26)live=false;return 'bk_synthetic_fixture_only';
  },
  fetchImpl:async(url,options)=>{egress++;assert.equal(new URL(url).hostname,'llm.bankr.bot');assert.equal(options.redirect,'error');return new Response(JSON.stringify({choices:[{message:{content:'fixture'}}]}));}
 });
 let rejected=false;
 try{
  const lease=await service.admitMessage(scope);
  if(testCase===14)socket.destroy();
  const auth=await service.authenticatePeer(lease.peer);
  await service.verifyCurrentChannel(lease.peer,auth.caller,command);
  const result=await service.completeModel(auth.session,testCase===27?request+' ':request,async()=>true);
  assert.equal(result.choices[0].message.content,'fixture');
  if(testCase===13){await assert.rejects(service.completeModel(auth.session,request,async()=>true));await service.authenticatePeer(lease.peer);}
  lease.release();assert.equal(await driver.releaseNative(binding),true);
 }catch(error){rejected=true;if([0,13,37,53].includes(testCase))console.error(error);}
 assert.equal(rejected,![0,13,37,53].includes(testCase));
 if([0,13,37,53].includes(testCase)){assert.equal(credentials,1);assert.equal(egress,1);}
 else{assert.equal(egress,0);assert.equal(credentials,testCase===26?1:0);}
}finally{clearTimeout(timer);socket.destroy();}
