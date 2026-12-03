import {createHash,randomBytes} from 'node:crypto';
import {types} from 'node:util';
import {performance} from 'node:perf_hooks';
import {publicReply} from './public-native-reply.mjs';
import {validateModelCalls,validateModelMessageData} from './llm-auth-boundary.mjs';
import {validateModelToolHistory} from './model-tool-history.mjs';
import {ModelCompletionLedger} from './model-completion-ledger.mjs';
const deny=()=>{throw Error('PROTECTED_MODEL_COMPLETION_REQUIRED');};
const fields=['accountId','agentId','ownerDeviceId','sessionId'];
const sha=text=>createHash('sha256').update(text).digest('hex');
const maxCommandBytes=400000;
const maxRequestBytes=196608;
// JSON string escaping can expand the inner payload by up to six times.
// The remaining space covers four bounded caller identifiers and envelope fields.
const maxInspectionWireBytes=6*maxRequestBytes+8192;
function authentication(value){
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const descriptors=Object.getOwnPropertyDescriptors(value);
 if(Reflect.ownKeys(descriptors).sort().join(',')!=='caller,session'||Object.values(descriptors).some(d=>!Object.hasOwn(d,'value')||!d.enumerable))deny();
 const caller=publicReply(descriptors.caller.value),session=descriptors.session.value;
 if(session===null||session===undefined||!caller||Array.isArray(caller)||Object.keys(caller).sort().join(',')!==[...fields].sort().join(',')||fields.some(k=>typeof caller[k]!=='string'||!caller[k]||caller[k].length>256||!caller[k].isWellFormed()||/[\x00-\x20\x7f]/.test(caller[k])))deny();
 return {caller:Object.freeze(caller),session};
}
// Trusted service only: never install this receiver or its ledger in a model
// worker. Authentication must resolve the actual protected peer, not body claims.
// Software callbacks/SQLite alone are not production attestation/availability.
function configurationData(value,allowed,required=allowed){
 if(value===null||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const descriptors=Object.getOwnPropertyDescriptors(value),names=Reflect.ownKeys(descriptors);
 if(names.some(name=>typeof name!=='string'||!allowed.includes(name))||required.some(name=>!Object.hasOwn(descriptors,name))||names.some(name=>!Object.hasOwn(descriptors[name],'value')||!descriptors[name].enumerable))deny();
 const result=Object.create(null);
 for(const name of names)Object.defineProperty(result,name,{value:descriptors[name].value,enumerable:true});
 return Object.freeze(result);
}
export function createModelCompletionReceiver(options){
 const names=['authenticatePeer','verifyCurrentChannel','inspectConnection','completeModel','ledger','model','privacy','policy'];
 const data=configurationData(options,names,names.filter(name=>name!=='privacy'));
 const {authenticatePeer,verifyCurrentChannel,inspectConnection,completeModel,ledger,model,policy}=data;
 const privacy=data.privacy===undefined?'private':data.privacy;
 if([authenticatePeer,verifyCurrentChannel,inspectConnection,completeModel].some(f=>typeof f!=='function'||types.isProxy(f))||types.isProxy(ledger)||!(ledger instanceof ModelCompletionLedger)||typeof model!=='string'||!model||!['private','zdr'].includes(privacy))deny();
 const limits=configurationData(policy,['dailyCostLimitMicrousd','maxConcurrentRequests','maxCostMicrousd','maxRequestsPerDay']);
 if(Object.keys(limits).sort().join(',')!=='dailyCostLimitMicrousd,maxConcurrentRequests,maxCostMicrousd,maxRequestsPerDay'||Object.values(limits).some(n=>!Number.isSafeInteger(n)||n<1)||limits.maxRequestsPerDay>1000000||limits.maxConcurrentRequests>32||limits.dailyCostLimitMicrousd>10000000000||limits.maxCostMicrousd>limits.dailyCostLimitMicrousd)deny();
 return async function receive(peer,encoded){
  let reservation,finished=false,providerStarted=false,active=true;
  let lastWall=Date.now(),lastTick=performance.now();
  if(!Number.isSafeInteger(lastWall)||lastWall<=0||!Number.isFinite(lastTick)||lastTick<0)deny();
  let inspectionExpires=lastWall+25000,monotonicExpires=lastTick+25000;
  // Wall time binds external receipts; local elapsed time cannot be extended by
  // a wall-clock adjustment. Check both around every asynchronous authority port.
  const now=()=>{const wall=Date.now(),tick=performance.now();
   if(!active||!Number.isSafeInteger(wall)||wall<lastWall||!Number.isFinite(tick)||tick<lastTick||wall>=inspectionExpires||tick>=monotonicExpires)deny();
   lastWall=wall;lastTick=tick;return wall;
  };
  const wait=async task=>{let timer;try{now();const result=await Promise.race([Promise.resolve().then(()=>{now();return task();}),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('PROTECTED_MODEL_COMPLETION_REQUIRED')),Math.max(1,Math.min(inspectionExpires-lastWall,monotonicExpires-lastTick)));})]);now();return result;}finally{clearTimeout(timer);}};
  try{
   if(typeof encoded!=='string'||encoded.length>maxCommandBytes||Buffer.byteLength(encoded)>maxCommandBytes)deny();
   const parsed=JSON.parse(encoded);
   if(!parsed||Array.isArray(parsed)||JSON.stringify(parsed)!==encoded||Object.keys(parsed).sort().join(',')!=='protocol,request,requestDigest,requestId'||parsed.protocol!=='imortal-model-completion-command-v1'||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(parsed.requestId??'')||typeof parsed.request!=='string'||Buffer.byteLength(parsed.request)>maxRequestBytes||parsed.requestDigest!==sha(parsed.request))deny();
   const command=Object.freeze(parsed),request=JSON.parse(command.request);
   if(!request||Array.isArray(request)||JSON.stringify(request)!==command.request||Object.keys(request).sort().join(',')!=='messages,model,privacy,purpose'||request.model!==model||request.privacy!==privacy||!['conversation','proposal'].includes(request.purpose)||!Array.isArray(request.messages)||request.messages.length<2||request.messages.length>64)deny();
   for(const [i,message] of request.messages.entries()){
    if(!message||Array.isArray(message)||!['system','user','assistant','tool'].includes(message.role)||(message.role==='system')!==(i===0))deny();
    const keys=message.role==='tool'?['role','content','tool_call_id']:message.role==='assistant'?['role','content','tool_calls']:['role','content'];
    if(Object.keys(message).some(k=>!keys.includes(k))||!Object.hasOwn(message,'content')||!(typeof message.content==='string'||message.role==='assistant'&&message.content===null)||message.role==='tool'&&(typeof message.tool_call_id!=='string'||!message.tool_call_id||message.tool_call_id.length>128))deny();
    validateModelMessageData(message);
   }
   if(request.purpose==='proposal'&&(request.messages.length!==2||request.messages[1].role!=='user'))deny();
   validateModelToolHistory(request.messages);
   const established=authentication(await wait(()=>authenticatePeer(peer)));
   const current=async()=>{
    now();const observed=authentication(await wait(()=>authenticatePeer(peer)));
    if(!Object.is(observed.session,established.session)||fields.some(k=>observed.caller[k]!==established.caller[k]))deny();
    if(await wait(()=>verifyCurrentChannel(peer,established.caller,command))!==true)deny();
    const after=authentication(await wait(()=>authenticatePeer(peer)));now();if(!Object.is(after.session,established.session)||fields.some(k=>after.caller[k]!==established.caller[k]))deny();return true;
   };
   const inspect=async(surface,content)=>{
    await current();
    const packet={protocol:'imortal-model-receiver-inspection-v1',caller:established.caller,requestId:command.requestId,requestDigest:command.requestDigest,surface,nonce:randomBytes(32).toString('hex'),content};
    const wire=JSON.stringify(packet);
    if(Buffer.byteLength(wire,'utf8')>maxInspectionWireBytes)deny();
    const started=now(),startedTick=lastTick,receipt=publicReply(await wait(()=>inspectConnection(peer,wire)));
    const observed=now();
    if(!receipt||Object.keys(receipt).sort().join(',')!=='accepted,expiresAt,packetDigest,protocol'||receipt.protocol!==packet.protocol||receipt.accepted!==true||receipt.packetDigest!==sha(wire)||!Number.isSafeInteger(receipt.expiresAt)||receipt.expiresAt<=observed||receipt.expiresAt>started+30000)deny();
    monotonicExpires=Math.min(monotonicExpires,startedTick+receipt.expiresAt-started);
    inspectionExpires=Math.min(inspectionExpires,receipt.expiresAt);await current();
   };
   await current();
   reservation=ledger.reserve({accountId:established.caller.accountId,requestId:command.requestId,requestDigest:command.requestDigest,now:now(),...limits});
   await inspect('request',command.request); // Independent of client scan receipts; quota precedes scanner work.
   await current();
   providerStarted=true;
   const provider=publicReply(await wait(()=>completeModel(established.session,command.request,current)));
   await current();
   if(!provider||!Array.isArray(provider.choices)||provider.choices.length!==1)deny();
   const source=provider.choices[0]?.message;
   if(!source||source.role!=='assistant'||!(typeof source.content==='string'||source.content===null))deny();
   const message={role:'assistant',content:source.content};
   if(source.tool_calls!==undefined)message.tool_calls=validateModelCalls(source.tool_calls);
   const data={choices:[{message}]};
   if(Buffer.byteLength(JSON.stringify(data))>(request.purpose==='proposal'?32768:65536))deny();
   await inspect('response',JSON.stringify(data));
   ledger.finish(reservation,'completed');finished=true;
   await current();
   return {protocol:'imortal-model-completion-result-v1',requestId:command.requestId,requestDigest:command.requestDigest,caller:established.caller,data};
  }catch{deny();}
  finally{active=false;if(reservation&&!finished){try{ledger.finish(reservation,providerStarted?'uncertain':'denied');}catch{/* Reserved rows still block replay/concurrency if reconciliation failed. */}}}
 };
}
