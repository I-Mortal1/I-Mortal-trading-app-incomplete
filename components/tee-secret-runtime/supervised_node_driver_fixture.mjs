// Trusted operator fixture only; never a product bootstrap or model tool.
import assert from 'node:assert/strict';
import {Socket} from 'node:net';
import {createHash} from 'node:crypto';
import {writeSync,readFileSync,writeFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
const [entry,modeString]=process.argv.slice(2),mode=Number(modeString);
assert(Object.keys(process.env).length===0);
assert.throws(()=>readFileSync('/proc/self/environ'),{code:'ERR_ACCESS_DENIED'});
assert.throws(()=>writeFileSync('/tmp/imortal-node-fixture-must-not-write','x'),{code:'ERR_ACCESS_DENIED'});
assert.throws(()=>spawnSync('/bin/true'),{code:'ERR_ACCESS_DENIED'});
assert.throws(()=>Function('return 1'));
const {createModelReceiverNativeDriver}=await import(entry);
const socket=new Socket({fd:3,readable:true,writable:true});socket.on('error',()=>{});
const timer=setTimeout(()=>process.exit(91),14500);
try{
 await new Promise((resolve,reject)=>{const onReadable=()=>{const b=socket.read(1);if(b){socket.removeListener('readable',onReadable);assert.equal(b[0],82);resolve();}};socket.on('readable',onReadable);socket.once('end',()=>reject(Error('BOOTSTRAP_ENDED')));socket.once('error',reject);});
 const requestId='07070707-0707-0707-0707-070707070707';
 const request=JSON.stringify({model:'fixture',privacy:'private',purpose:'conversation',messages:[{role:'system',content:'Fixture policy'},{role:'user',content:'Fixture request'}]});
 const command={protocol:'imortal-model-completion-command-v1',request,requestDigest:createHash('sha256').update(request).digest('hex'),requestId};
 const scope={protocol:'imortal-model-channel-admission-v1',wireSha256:mode===1?'06'.repeat(32):createHash('sha256').update(JSON.stringify(command)).digest('hex'),requestId};
 const driver=createModelReceiverNativeDriver({input:socket,output:socket,scope,channelBinding:(mode===2?'0e':'0d').repeat(32),clock:()=>1001000,transportCurrent:async()=>mode!==3});
 await assert.rejects(driver.admitNative(scope),{message:'PROTECTED_MODEL_NATIVE_DRIVER_REQUIRED'});
 writeSync(4,Buffer.from('D'));
}finally{clearTimeout(timer);socket.destroy();}
