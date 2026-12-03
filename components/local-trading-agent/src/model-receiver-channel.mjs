import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {performance} from 'node:perf_hooks';
import {Readable,Writable} from 'node:stream';
import {once} from 'node:events';
import {publicReply} from './public-native-reply.mjs';
const deny=()=>{throw Error('PROTECTED_MODEL_CHANNEL_REQUIRED');};
const signalAborted=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get;
const eventAdd=EventTarget.prototype.addEventListener,eventRemove=EventTarget.prototype.removeEventListener;
const aborted=signal=>{try{return Reflect.apply(signalAborted,signal,[]);}catch{deny();}};
const listen=(signal,operation,callback)=>Reflect.apply(operation,signal,['abort',callback,{once:true}]);

const MAX=400000;
const usedStreams=new WeakSet();
// Trusted inherited byte-channel composition only. No listener, executable,
// endpoint, environment, file or signing capability is provided here.
// admitMessage MUST be backed by the independently admitted native channel and
// resolve its actual peer, immutable runtime and current per-message authority.
// A software lease/label is not production attestation; no default port exists.
function channelConfigurationData(value,allowed,required){
 if(value===null||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const descriptors=Object.getOwnPropertyDescriptors(value),names=Reflect.ownKeys(descriptors);
 if(names.some(name=>typeof name!=='string'||!allowed.includes(name))||required.some(name=>!Object.hasOwn(descriptors,name))||names.some(name=>!Object.hasOwn(descriptors[name],'value')||!descriptors[name].enumerable))deny();
 const result=Object.create(null);
 for(const name of names)Object.defineProperty(result,name,{value:descriptors[name].value,enumerable:true});
 return Object.freeze(result);
}
export async function serveModelReceiverChannel(options){
 const data=channelConfigurationData(options,['input','output','admitMessage','receive','signal','maxMessages','lifetimeMs'],['input','output','admitMessage','receive']);
 const {input,output,admitMessage,receive}=data,signal=data.signal===undefined?null:data.signal,maxMessages=data.maxMessages===undefined?16:data.maxMessages,lifetimeMs=data.lifetimeMs===undefined?30000:data.lifetimeMs;
 if(types.isProxy(input)||!(input instanceof Readable)||types.isProxy(output)||!(output instanceof Writable)||typeof admitMessage!=='function'||types.isProxy(admitMessage)||typeof receive!=='function'||types.isProxy(receive)||(signal!==null&&types.isProxy(signal))||!Number.isInteger(maxMessages)||maxMessages<1||maxMessages>64||!Number.isInteger(lifetimeMs)||lifetimeMs<1000||lifetimeMs>60000)deny();
 if(signal!==null)aborted(signal);
 if(usedStreams.has(input)||usedStreams.has(output)||input.destroyed||output.destroyed||output.writableEnded)deny();usedStreams.add(input);usedStreams.add(output);
 const controller=new AbortController(),buffer=Buffer.alloc(MAX),decoder=new TextDecoder('utf-8',{fatal:true});
 let active=true,owned=null,chunkOwned=null,retirementFailed=false,leaseTimer,timer,used=0,count=0,last=Date.now(),lastTick=performance.now();
 const deadline=last+lifetimeMs,monotonicDeadline=lastTick+lifetimeMs;
 const now=()=>{const n=Date.now(),tick=performance.now();if(!Number.isSafeInteger(last)||last<=0||!Number.isSafeInteger(n)||n<last||!Number.isFinite(lastTick)||lastTick<0||!Number.isFinite(tick)||tick<lastTick)deny();last=n;lastTick=tick;return n;};
 const current=()=>{const wall=now();if(!active||retirementFailed||controller.signal.aborted||wall>=deadline||lastTick>=monotonicDeadline||owned&&(wall>=owned.expiresAt||lastTick>=owned.monotonicExpires))deny();};
 // I_Mortal: retirement is a trusted, bounded synchronous void contract. A
 // throw/non-void/async result is uncertainty, never permission for a new lease.
 // Suppress native Promise rejection without inspecting arbitrary thenables.
 // A blocked callback still requires independent native watchdog enforcement.
 const retireLease=lease=>{try{const result=lease.release();if(result!==undefined){retirementFailed=true;if(types.isPromise(result))Promise.prototype.then.call(result,undefined,()=>{});}}catch{retirementFailed=true;}};
 const retire=()=>{clearTimeout(leaseTimer);const lease=owned;owned=null;if(lease)retireLease(lease);if(retirementFailed){active=false;controller.abort();input.destroy();output.destroy();}};
 const stop=()=>{if(!active)return;active=false;retire();controller.abort();input.destroy();output.destroy();};
 const onAbort=()=>stop();if(signal!==null)listen(signal,eventAdd,onAbort);
 const wait=async promise=>{const task=Promise.resolve(promise);task.catch(()=>{});current();let cancel;try{const result=await Promise.race([task,new Promise((_,reject)=>{cancel=()=>reject(Error('PROTECTED_MODEL_CHANNEL_REQUIRED'));if(controller.signal.aborted)cancel();else controller.signal.addEventListener('abort',cancel,{once:true});})]);current();return result;}finally{if(cancel)controller.signal.removeEventListener('abort',cancel);}};
 input.on('error',stop);output.on('error',stop);output.on('close',()=>{if(!output.writableFinished)stop();});
 function lease(value,context,started,startedTick){
  if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
  const d=Object.getOwnPropertyDescriptors(value);
  const cleanup=d.release&&Object.hasOwn(d.release,'value')&&typeof d.release.value==='function'&&!types.isProxy(d.release.value)?d.release.value:null;
  try{
   if(Reflect.ownKeys(d).length!==4||['peer','wireSha256','expiresAt','release'].some(k=>!Object.hasOwn(d[k]??{},'value')||!d[k].enumerable))deny();
   const peer=d.peer.value,release=d.release.value,expiresAt=d.expiresAt.value;
   if(!peer||typeof peer!=='object'||types.isProxy(peer)||Buffer.isBuffer(peer)||ArrayBuffer.isView(peer)||!Object.isFrozen(peer)||typeof release!=='function'||types.isProxy(release)||d.wireSha256.value!==context.wireSha256||!Number.isSafeInteger(expiresAt)||expiresAt<=now()||expiresAt>Math.min(deadline,now()+30000))deny();
   const monotonicExpires=Math.min(monotonicDeadline,startedTick+expiresAt-started);
   if(lastTick>=monotonicExpires)deny();
   return {peer,release,expiresAt,monotonicExpires};
  }catch{if(cleanup)retireLease({release:cleanup});deny();}
 }
 try{
  if(signal!==null&&aborted(signal))deny();current();timer=setTimeout(stop,lifetimeMs);
  for await(const incoming of input){
   current();if(!Buffer.isBuffer(incoming)||types.isProxy(incoming)||incoming.length>MAX)deny();
   // Snapshot a bounded chunk BEFORE the first callback can yield. Never retain
   // caller-owned bytes across asynchronous admission or process an oversized
   // aggregate allocation. One fixed frame buffer bounds fragment overhead too.
   const chunk=Buffer.from(incoming);chunkOwned=chunk;let offset=0;
   while(offset<chunk.length){
    const newline=chunk.indexOf(10,offset),end=newline<0?chunk.length:newline,length=end-offset;
    if(used+length>MAX)deny();chunk.copy(buffer,used,offset,end);used+=length;offset=end+(newline<0?0:1);
    if(newline<0)break;
    if(!used||count>=maxMessages)deny();
    const wire=decoder.decode(buffer.subarray(0,used));buffer.fill(0,0,used);used=0;
    const command=JSON.parse(wire);
    if(!command||Array.isArray(command)||JSON.stringify(command)!==wire||Object.keys(command).sort().join(',')!=='protocol,request,requestDigest,requestId'||command.protocol!=='imortal-model-completion-command-v1'||typeof command.request!=='string'||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(command.requestId??'')||command.requestDigest!==createHash('sha256').update(command.request).digest('hex'))deny();
    const context=Object.freeze({protocol:'imortal-model-channel-admission-v1',wireSha256:createHash('sha256').update(wire).digest('hex'),requestId:command.requestId});
    const started=now(),startedTick=lastTick;
    const admission=Promise.resolve().then(()=>{current();return admitMessage(context);}).then(value=>{const acquired=lease(value,context,started,startedTick);if(!active||controller.signal.aborted){retireLease(acquired);deny();}owned=acquired;return acquired;});
    await wait(admission);leaseTimer=setTimeout(stop,Math.max(1,Math.min(owned.expiresAt-now(),owned.monotonicExpires-lastTick)));
    try{
     const response=publicReply(await wait(Promise.resolve().then(()=>{current();return receive(owned.peer,wire);})));current();
     if(!response||Object.keys(response).sort().join(',')!=='caller,data,protocol,requestDigest,requestId'||response.protocol!=='imortal-model-completion-result-v1'||response.requestId!==command.requestId||response.requestDigest!==command.requestDigest)deny();
     const encoded=JSON.stringify(response);if(Buffer.byteLength(encoded)>262000)deny();
     if(!output.write(encoded+'\n'))await wait(once(output,'drain',{signal:controller.signal}));
     current();count++;
    }finally{retire();}
   }
   chunk.fill(0);chunkOwned=null;
  }
  current();if(used)deny();
  await wait(new Promise((resolve,reject)=>{output.once('error',reject);output.end(resolve);}));
  return Object.freeze({completed:count});
 }catch{deny();}
 finally{active=false;clearTimeout(timer);retire();controller.abort();if(signal!==null)listen(signal,eventRemove,onAbort);buffer.fill(0);chunkOwned?.fill(0);input.destroy();if(!output.writableFinished)output.destroy();}
}
