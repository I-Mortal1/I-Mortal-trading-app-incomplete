// Operator-only actual-Node fixture. Abstract Unix endpoint/test bootstrap are
// NOT product transport configuration, attestation or an accepting native host.
import {createConnection} from 'node:net';
import {Writable} from 'node:stream';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const {createModelReceiverNativeDriver}=await import(process.argv[4]==='source'||!process.argv[4]?'../src/model-receiver-native-driver.mjs':process.argv[4]);
import {createModelReceiverLeaseBridge} from '../src/model-receiver-lease-bridge.mjs';
const [name,index]=process.argv.slice(2),testCase=Number(index);
const timer=setTimeout(()=>process.exit(91),12000);
const socket=createConnection({path:'\0'+name});socket.on('error',()=>{});
let output=socket;
try{
 await new Promise((resolve,reject)=>{
  const readable=()=>{const value=socket.read(1);if(value){socket.removeListener('readable',readable);assert.equal(value[0],82);resolve();}};
  socket.on('readable',readable);socket.once('end',()=>reject(Error('FIXTURE_BOOTSTRAP_ENDED')));socket.once('error',reject);
 });
 assert(![10,11].includes(testCase));
 const requestId='07070707-0707-0707-0707-070707070707',request='fixture',requestDigest=createHash('sha256').update(request).digest('hex');
 const command={protocol:'imortal-model-completion-command-v1',request,requestDigest,requestId};
 const scope={protocol:'imortal-model-channel-admission-v1',wireSha256:createHash('sha256').update(JSON.stringify(command)).digest('hex'),requestId};
 if(testCase===8)scope.wireSha256='06'.repeat(32);
 if(testCase===1)output=new Writable({write(bytes,e,done){let offset=0;const next=()=>{if(offset===bytes.length){done();return;}const part=bytes.subarray(offset,offset+13);offset+=part.length;socket.write(part,()=>setImmediate(next));};next();}});
 const driver=createModelReceiverNativeDriver({input:socket,output,scope,channelBinding:(testCase===15?'0e':'0d').repeat(32),clock:()=>1001000,transportCurrent:async()=>testCase!==9});
 let rejected=false;
 try{
  if(testCase===13){const a=await driver.admitNative(scope);assert.equal(await driver.releaseNative(a.binding),true);}
  else{
   let binding;const bridge=createModelReceiverLeaseBridge({...driver,admitNative:async c=>{const result=await driver.admitNative(c);binding=result.binding;return result;}});
   const lease=await bridge.admitMessage(scope);
   if(testCase===14)socket.destroy();
   const auth=await bridge.authenticatePeer(lease.peer);assert.equal(auth.caller.accountId,'account');assert.equal(JSON.stringify(lease.peer),'{}');
   await bridge.verifyCurrentChannel(lease.peer,auth.caller,command);await bridge.authorizeSession(auth.session);
   lease.release();assert.equal(await driver.releaseNative(binding),true);
  }
 }catch{rejected=true;}
 assert.equal(rejected,![0,1,2,13,24].includes(testCase));
}catch(error){if(![10,11].includes(testCase))throw error;}
finally{clearTimeout(timer);socket.destroy();if(output!==socket)output.destroy();}
