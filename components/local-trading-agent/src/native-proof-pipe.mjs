import {requireAcceptedDeviceApprovalSigningProfile} from './treasury-jit-signing.mjs';
import {AsyncLocalStorage} from 'node:async_hooks';
import {randomUUID} from 'node:crypto';
import {isUtf8} from 'node:buffer';
import {types as utilTypes} from 'node:util';
import {publicReply} from './public-native-reply.mjs';
import {performance} from 'node:perf_hooks';
import {watchNativeWorkerAbort,publicNativeWorkerFailure} from './native-worker-abort.mjs';
import {snapshotTradingProofMessage} from './trading-proof-message.mjs';
import {parseStrictNativeJson} from './strict-native-json.mjs';
const context=new AsyncLocalStorage();
// Duplex framing is required: continue reading proof responses while the app
// request is waiting for a hardware signature. No callback may outlive its parent.
export async function serveNativeProofPipe({input,output,dispatch,onReady,signal}){
 const pending=new Map(),waits=new Set();let active=null,buffer=Buffer.alloc(0),queue=Promise.resolve(),queued=0,failed=false;
 let writer=Promise.resolve(),queuedWrites=0,writeFailure=null;
 function retire(){
  failed=true;
  for(const cancel of [...waits])cancel();
  for(const item of pending.values()){clearTimeout(item.timer);item.reject(Error('DEVICE_ENROLLMENT_REQUIRED'));}pending.clear();
  try{input.destroy?.();}catch{/* terminal even if input cannot be interrupted */}
 }
 function drain(remaining){return new Promise((resolve,reject)=>{
  let timer;
  const clean=()=>{clearTimeout(timer);waits.delete(cancel);output.removeListener('drain',done);output.removeListener('error',bad);output.removeListener('close',closed);};
  const done=()=>{clean();resolve();},bad=()=>{clean();reject(Error('NATIVE_OUTPUT_FAILED'));},closed=()=>{clean();reject(Error('NATIVE_OUTPUT_CLOSED'));};
  const cancel=()=>{clean();reject(Error('NATIVE_PIPE_RETIRED'));};
  waits.add(cancel);timer=setTimeout(()=>{clean();reject(Error('NATIVE_OUTPUT_DEADLINE'));},remaining);
  output.once('drain',done);output.once('error',bad);output.once('close',closed);
  if(failed)cancel();else if(output.destroyed===true||output.writableEnded===true)closed();
 });}
 function currentParent(parent){
  if(failed||parent!==active||performance.now()>=parent.deadline)throw Error('NATIVE_REQUEST_DEADLINE');
 }
 function write(value,parent){
  if(failed)throw Error('NATIVE_PIPE_RETIRED');
  currentParent(parent);
  const wire=JSON.stringify(publicReply(value));if(Buffer.byteLength(wire)>262000)throw Error('NATIVE_REPLY_TOO_LARGE');
  // Eight pending proofs plus one final reply; no unbounded output queue.
  if(queuedWrites>=9)throw Error('NATIVE_OUTPUT_QUEUE_FULL');
  queuedWrites++;const deadline=Math.min(parent.deadline,performance.now()+5000);
  const operation=writer.then(async()=>{
   if(failed)throw Error('NATIVE_PIPE_RETIRED');
   currentParent(parent);
   const remaining=deadline-performance.now();if(remaining<=0)throw Error('NATIVE_OUTPUT_DEADLINE');
   if(output.destroyed===true||output.writableEnded===true)throw Error('NATIVE_OUTPUT_CLOSED');
   let accepted;try{accepted=output.write(wire+'\n');}catch{throw Error('NATIVE_OUTPUT_FAILED');}
   if(performance.now()>=deadline)throw Error('NATIVE_OUTPUT_DEADLINE');
   if(!accepted)await drain(Math.max(0,deadline-performance.now()));
   if(failed)throw Error('NATIVE_PIPE_RETIRED');
   currentParent(parent);
   if(performance.now()>=deadline)throw Error('NATIVE_OUTPUT_DEADLINE');
  });
  writer=operation.catch(()=>{});
  operation.then(()=>{queuedWrites--;},error=>{queuedWrites--;if(!writeFailure)writeFailure=error;retire();});
  return operation;
 }
 const proveTradingDevicePossession=async(device,message)=>{
  requireAcceptedDeviceApprovalSigningProfile();
  const parent=context.getStore();
  if(failed||!parent||parent!==active||performance.now()>=parent.deadline||pending.size>=8)throw Error('DEVICE_ENROLLMENT_REQUIRED');
  const proofMessage=snapshotTradingProofMessage(device,message);
  const id=randomUUID();
  return new Promise((resolve,reject)=>{
   const timer=setTimeout(()=>{pending.delete(id);reject(Error('DEVICE_ENROLLMENT_REQUIRED'));},Math.max(0,parent.deadline-performance.now()));
   pending.set(id,{parent,resolve,reject,timer});
   const denied=()=>{clearTimeout(timer);pending.delete(id);reject(Error('DEVICE_ENROLLMENT_REQUIRED'));};
   try{write({channel:'imortal.trading-proof.v1',id,parentRequestId:parent.requestId,method:'prove-trading-enrollment',payload:{messageBase64:proofMessage.toString('base64')}},parent).catch(denied);}catch{denied();}
  });
 };
 const lifetime=watchNativeWorkerAbort(signal,retire);
 try{
  lifetime.check();
  // Trusted factory receives a proof handle, never an account/session assertion.
  if(onReady)dispatch=await Promise.race([onReady({proveTradingDevicePossession}),lifetime.interrupted]);
  lifetime.check();
  if(typeof dispatch!=='function')throw Error('NATIVE_HOST_INTEGRATION_REQUIRED');
  for await(const chunk of input){
   if(utilTypes.isProxy(chunk)||typeof chunk!=='string'&&!Buffer.isBuffer(chunk))throw Error('INVALID_NATIVE_REQUEST');
   if(typeof chunk==='string'&&Buffer.byteLength(chunk)>1048576)throw Error('NATIVE_REQUEST_TOO_LARGE');
   const bytes=typeof chunk==='string'?Buffer.from(chunk):chunk;let start=0;
   while(start<bytes.length){
    const end=bytes.indexOf(10,start),stop=end<0?bytes.length:end,part=bytes.subarray(start,stop);
    if(buffer.length+part.length>32768)throw Error('NATIVE_REQUEST_TOO_LARGE');
    const frame=buffer.length?Buffer.concat([buffer,part]):part;
    if(end<0){buffer=Buffer.from(frame);break;}
    buffer=Buffer.alloc(0);start=end+1;
    if(!isUtf8(frame))throw Error('INVALID_NATIVE_REQUEST');
    let envelope;try{envelope=parseStrictNativeJson(frame.toString('utf8'));}catch{throw Error('INVALID_NATIVE_REQUEST');}
    if(!envelope||typeof envelope!=='object'||Array.isArray(envelope))throw Error('INVALID_NATIVE_REQUEST');
    if(envelope.channel==='imortal.trading-proof.v1'){
     const expected=envelope.ok===true?['channel','id','ok','parentRequestId','signatureBase64']:['channel','error','id','ok','parentRequestId'];
     const keys=Object.keys(envelope).sort();
     if(keys.length!==expected.length||keys.some((key,index)=>key!==expected[index])||
        typeof envelope.id!=='string'||typeof envelope.parentRequestId!=='string'||
        (envelope.ok!==true&&(envelope.ok!==false||envelope.error!=='DEVICE_ENROLLMENT_REQUIRED')))
      throw Error('INVALID_NATIVE_PROOF_REPLY');
     const item=pending.get(envelope.id);
     if(!item||item.parent!==active||envelope.parentRequestId!==item.parent.requestId)throw Error('INVALID_NATIVE_PROOF_REPLY');
     pending.delete(envelope.id);clearTimeout(item.timer);
     if(performance.now()>=item.parent.deadline){item.reject(Error('DEVICE_ENROLLMENT_REQUIRED'));throw Error('NATIVE_REQUEST_DEADLINE');}
     if(envelope.ok!==true){item.reject(Error('DEVICE_ENROLLMENT_REQUIRED'));continue;}
     if(typeof envelope.signatureBase64!=='string'||! /^[A-Za-z0-9+/]{86}==$/.test(envelope.signatureBase64)){item.reject(Error('DEVICE_PROOF_OF_POSSESSION_FAILED'));continue;}
     const signature=Buffer.from(envelope.signatureBase64,'base64');
     if(signature.length!==64||signature.toString('base64')!==envelope.signatureBase64){item.reject(Error('DEVICE_PROOF_OF_POSSESSION_FAILED'));continue;}
     item.resolve(signature);continue;
    }
    if(queued>=1||active)throw Error('ONBOARDING_ALREADY_ACTIVE');
    const id=envelope.message?.id;
    if(typeof id!=='string')throw Error('INVALID_NATIVE_REQUEST');
    queued++;
    queue=queue.then(async()=>{
     if(failed)return;
     // Correlation IDs are public and reusable. Authority follows this private
     // per-invocation object identity, never equality of caller-selected text.
     const invocation=Object.freeze({requestId:id,deadline:performance.now()+90000});queued--;active=invocation;
     try{const reply=await context.run(invocation,()=>dispatch(envelope));if(!reply)throw Error('INVALID_NATIVE_REQUEST');currentParent(invocation);await write(reply,invocation);}
     finally{active=null;for(const[key,item]of pending)if(item.parent===invocation){clearTimeout(item.timer);item.reject(Error('DEVICE_ENROLLMENT_REQUIRED'));pending.delete(key);}}
    });
    // Observe immediately so malformed/failed dispatch cannot become unhandled.
    queue.catch(retire);
   }
   if(buffer.length>32768)throw Error('NATIVE_REQUEST_TOO_LARGE');
  }
  if(buffer.length)throw Error('INCOMPLETE_NATIVE_REQUEST');
  if(active&&pending.size)throw Error('INCOMPLETE_NATIVE_PROOF');
  await Promise.race([queue,lifetime.interrupted]);
  lifetime.check();
 }catch(error){lifetime.check();throw publicNativeWorkerFailure(writeFailure??error);}
 finally{lifetime.close();retire();}
}
