import {types} from 'node:util';
import {Readable,Writable} from 'node:stream';
import {performance} from 'node:perf_hooks';
const monotonicNow=performance.now.bind(performance);
const deny=()=>{throw Error('PROTECTED_MODEL_NATIVE_DRIVER_REQUIRED');};
const ownedStreams=new WeakSet();
const opaque=()=>Object.freeze(Object.create(null));
const uuid=x=>typeof x==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(x);
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function record(x,names){
 if(!x||typeof x!=='object'||types.isProxy(x)||![Object.prototype,null].includes(Object.getPrototypeOf(x)))deny();
 const d=Object.getOwnPropertyDescriptors(x);
 if(Reflect.ownKeys(d).length!==names.length||names.some(k=>!Object.hasOwn(d[k]??{},'value')||!d[k].enumerable))deny();
 return Object.fromEntries(names.map(k=>[k,d[k].value]));
}
function scope(x){const c=record(x,['protocol','wireSha256','requestId']);if(c.protocol!=='imortal-model-channel-admission-v1'||!hex(c.wireSha256)||!uuid(c.requestId))deny();return Object.freeze(c);}
// Trusted inherited-stream driver ONLY. No endpoints, listener, executable,
// environment/files, credential resolver, native addon or signing API. Factory
// must independently admit the ACTUAL relay/streams and supply transportCurrent;
// a wire success/frozen label is not attestation. Capability bytes stay native.
export function createModelReceiverNativeDriver(options){
 const {input,output,scope:declared,channelBinding,clock,transportCurrent}=record(options,['input','output','scope','channelBinding','clock','transportCurrent']);
 if(types.isProxy(input)||!(input instanceof Readable)||types.isProxy(output)||!(output instanceof Writable)||!hex(channelBinding)||[clock,transportCurrent].some(f=>typeof f!=='function'||types.isProxy(f))||input.destroyed||output.destroyed||ownedStreams.has(input)||ownedStreams.has(output))deny();
 const expected=scope(declared),frame=Buffer.from(expected.wireSha256,'hex'),id=Buffer.from(expected.requestId.replaceAll('-',''),'hex'),channel=Buffer.from(channelBinding,'hex');
 let last=-1,lastTick=-1,expiryTick=Infinity;
 const now=()=>{let n,tick;try{n=clock();tick=monotonicNow();}catch{deny();}if(!Number.isSafeInteger(n)||n<0||n<last||n>Number.MAX_SAFE_INTEGER-15000||!Number.isFinite(tick)||tick<0||tick<lastTick)deny();last=n;lastTick=tick;return n;};
 const started=now(),startedTick=lastTick,deadline=started+15000,monotonicDeadline=startedTick+15000,controller=new AbortController(),buffer=Buffer.alloc(1112);
 ownedStreams.add(input);ownedStreams.add(output);
 let failed=false,closed=false,closing=false,released=false,admissionStarted=false,binding=null,principal=null,expiry=0,sequence=0,queued=0,tail=Promise.resolve(),pending=null,used=0,releaseReplyBuffered=false,releasePromise=null;
 const session=opaque();let timer;
 const local=()=>{if(failed||closed||controller.signal.aborted||now()>=deadline||lastTick>=monotonicDeadline)deny();};
 function stop(){if(failed||closed)return;failed=true;clearTimeout(timer);buffer.fill(0);const p=pending;pending=null;p?.reject(Error('PROTECTED_MODEL_NATIVE_DRIVER_REQUIRED'));controller.abort();input.destroy();output.destroy();}
 const onEnd=()=>{if(!releaseReplyBuffered)stop();};
 input.on('error',stop);output.on('error',stop);input.on('end',onEnd);input.on('close',onEnd);output.on('close',onEnd);
 input.on('data',chunk=>{
  try{
   local();if(!pending||!Buffer.isBuffer(chunk)||types.isProxy(chunk)||chunk.length<1||chunk.length>1112-used)deny();
   chunk.copy(buffer,used);used+=chunk.length;
   if(used===1112){const p=pending,bytes=Buffer.from(buffer);buffer.fill(0);used=0;pending=null;releaseReplyBuffered=p.opcode===4;p.resolve(bytes);}
  }catch{stop();}
 });
 timer=setTimeout(stop,15000);
 async function wait(value){
  const task=Promise.resolve(value);task.catch(()=>{});let abort;
  try{local();return await Promise.race([task,new Promise((_,reject)=>{abort=()=>reject(Error('PROTECTED_MODEL_NATIVE_DRIVER_REQUIRED'));if(controller.signal.aborted)abort();else controller.signal.addEventListener('abort',abort,{once:true});})]);}
  finally{if(abort)controller.signal.removeEventListener('abort',abort);}
 }
 async function trusted(){local();if(await wait(Promise.resolve().then(()=>{local();return transportCurrent();}))!==true)deny();local();}
 function decode(raw,opcode,seq){
  if(raw.length!==1112||raw.subarray(0,8).toString('latin1')!=='IMLR0001'||raw.readUInt32BE(8)!==opcode||raw.readUInt32BE(12)!==seq||raw.readUInt32BE(16)!==1||raw.readUInt32BE(20)!==0||!raw.subarray(32,64).equals(frame)||!raw.subarray(64,80).equals(id))deny();
  const n=raw.readBigUInt64BE(24);if(n>BigInt(Number.MAX_SAFE_INTEGER))deny();const expiresAt=Number(n);
  if(opcode===4?expiresAt!==0:expiresAt<=now()||expiresAt>deadline||expiry&&expiresAt>expiry)deny();
  const ids=[];
  for(let i=0;i<4;i++){
   const start=80+i*258,length=raw.readUInt16BE(start),data=raw.subarray(start+2,start+258);
   if(opcode!==3){if(length||data.some(x=>x!==0))deny();continue;}
   if(length<1||length>256||data.subarray(0,length).some(x=>x<33||x>126)||data.subarray(length).some(x=>x!==0))deny();ids.push(data.subarray(0,length).toString('ascii'));
  }
  if(opcode===3){const c=Object.freeze({accountId:ids[0],agentId:ids[1],ownerDeviceId:ids[2],sessionId:ids[3]});if(principal&&Object.keys(c).some(k=>c[k]!==principal[k]))deny();principal=c;}
  if(opcode!==4){const candidateTick=Math.min(monotonicDeadline,startedTick+(expiresAt-started));if(lastTick>=candidateTick)deny();expiryTick=Math.min(expiryTick,candidateTick);expiry=expiresAt;}return {expiresAt};
 }
 function enqueue(opcode){
  try{local();if(queued>=32&&opcode!==4||sequence+queued>=255&&opcode!==4)deny();}catch{return Promise.reject(Error('PROTECTED_MODEL_NATIVE_DRIVER_REQUIRED'));}
  queued++;
  const job=tail.then(async()=>{
   try{
    local();await trusted();if(sequence>=256||opcode!==4&&sequence>=255||opcode!==4&&expiry&&(now()>=expiry||lastTick>=expiryTick))deny();
    const seq=++sequence,request=Buffer.alloc(96);request.write('IMLC0001',0,'ascii');request.writeUInt32BE(opcode,8);request.writeUInt32BE(seq,12);frame.copy(request,16);id.copy(request,48);channel.copy(request,64);
    const response=new Promise((resolve,reject)=>{pending={opcode,resolve,reject};});response.catch(()=>{});
    output.write(request);const raw=await wait(response);local();await trusted();const result=decode(raw,opcode,seq);local();return result;
   }catch{stop();deny();}
  });
  tail=job.then(()=>{},()=>{});job.finally(()=>{queued--;}).catch(()=>{});return job;
 }
 function matching(c){const x=scope(c);if(x.wireSha256!==expected.wireSha256||x.requestId!==expected.requestId){stop();deny();}}
 function known(b){if(!binding||b!==binding)deny();}
 async function admitNative(c){
  if(admissionStarted)deny();admissionStarted=true;
  try{matching(c);const r=await enqueue(1);local();binding=opaque();return Object.freeze({binding,wireSha256:expected.wireSha256,requestId:expected.requestId,expiresAt:r.expiresAt});}catch{stop();deny();}
 }
 async function checkNative(b,c){known(b);if(closing)deny();matching(c);const r=await enqueue(2);if(closing)deny();local();return Object.freeze({accepted:true,expiresAt:r.expiresAt,wireSha256:expected.wireSha256,requestId:expected.requestId});}
 async function authenticateNative(b,c){known(b);if(closing)deny();matching(c);await enqueue(3);if(closing)deny();local();return Object.freeze({caller:principal,session});}
 function releaseNative(b){
  try{known(b);if(released)return Promise.resolve(true);if(releasePromise)return releasePromise;local();closing=true;
   releasePromise=enqueue(4).then(()=>{released=true;closed=true;clearTimeout(timer);buffer.fill(0);controller.abort();input.destroy();output.destroy();return true;});return releasePromise;
  }catch{return Promise.reject(Error('PROTECTED_MODEL_NATIVE_DRIVER_REQUIRED'));}
 }
 return Object.freeze({admitNative,checkNative,authenticateNative,releaseNative,clock});
}
