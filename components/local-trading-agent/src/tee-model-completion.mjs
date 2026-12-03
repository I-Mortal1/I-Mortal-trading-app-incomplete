import {pinGateway as captureGateway} from './pinned-gateway.mjs';
import {createHash,randomUUID} from 'node:crypto';
import {types} from 'node:util';
import {performance} from 'node:perf_hooks';
import {validateModelToolHistory} from './model-tool-history.mjs';
import {publicReply} from './public-native-reply.mjs';
import {publicToolData,validateModelCalls,rejectAuthenticationCode} from './llm-auth-boundary.mjs';

// Shared native-to-attested-service adapter, not an attestation implementation.
// Only trusted composition may install gateway. Its verifier must bind actual
// current channel identity, immutable workload and independent revocation.
// No endpoint, credential resolver, signer, shell or filesystem fallback exists.
const deny=()=>{throw Error('PROTECTED_MODEL_COMPLETION_REQUIRED');};
const fields=['accountId','agentId','ownerDeviceId','sessionId'];
function identity(value){
 const result=publicReply(value);
 if(!result||Array.isArray(result)||Object.keys(result).sort().join(',')!==[...fields].sort().join(',')||fields.some(k=>typeof result[k]!=='string'||!result[k]||result[k].length>256||/[\x00-\x20\x7f]/.test(result[k])))deny();
 return Object.freeze(result);
}
function pinGateway(gateway){return captureGateway(gateway,['verifyCurrentChannel','executeModelCompletion'],'PROTECTED_MODEL_COMPLETION_REQUIRED');}
function validateWire(wire){
 if(typeof wire!=='string'||Buffer.byteLength(wire)>196608)deny();
 const value=JSON.parse(wire);
 if(!value||Array.isArray(value)||JSON.stringify(value)!==wire||Object.keys(value).sort().join(',')!=='messages,model,privacy,purpose'||!['conversation','proposal'].includes(value.purpose)||!['private','zdr'].includes(value.privacy)||typeof value.model!=='string'||!value.model||value.model.length>128||!Array.isArray(value.messages)||value.messages.length<2||value.messages.length>64)deny();
 for(const [index,message] of value.messages.entries()){
  if(!message||Array.isArray(message)||!['system','user','assistant','tool'].includes(message.role)||(message.role==='system')!==(index===0))deny();
  const allowed=message.role==='tool'?['role','tool_call_id','content']:message.role==='assistant'?['role','content','tool_calls']:['role','content'];
  if(Object.keys(message).some(k=>!allowed.includes(k))||!Object.hasOwn(message,'content')||!(message.content===null||typeof message.content==='string'))deny();
  if(message.role!=='assistant'&&typeof message.content!=='string'||message.role==='tool'&&(typeof message.tool_call_id!=='string'||!message.tool_call_id||message.tool_call_id.length>128))deny();
  if(message.tool_calls!==undefined)validateModelCalls(message.tool_calls);
  if(message.role==='user')rejectAuthenticationCode(message.content);
 }
 if(value.purpose==='proposal'&&(value.messages.length!==2||value.messages[1].role!=='user'))deny();
 validateModelToolHistory(value.messages);
 return value;
}
function gatewayConfigurationData(value){
 if(value===null||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const descriptors=Object.getOwnPropertyDescriptors(value),names=Reflect.ownKeys(descriptors);
 if(!Object.hasOwn(descriptors,'authenticate')||names.some(name=>typeof name!=='string'||!['authenticate','gateway'].includes(name))||names.some(name=>!Object.hasOwn(descriptors[name],'value')||!descriptors[name].enumerable))deny();
 const result=Object.create(null);
 for(const name of names)Object.defineProperty(result,name,{value:descriptors[name].value,enumerable:true});
 return Object.freeze(result);
}
export class TeeModelCompletion {
 #auth;#gateway;#busy=new Set();#port=null;
 constructor(options){
  const data=gatewayConfigurationData(options),authenticate=data.authenticate,gateway=data.gateway===undefined?null:data.gateway;
  if(typeof authenticate!=='function'||types.isProxy(authenticate)||types.isGeneratorFunction(authenticate)||types.isProxy(gateway))deny();
  this.#auth=captureGateway(Object.freeze({authenticate:Function.prototype.bind.call(authenticate,this)}),['authenticate'],'PROTECTED_MODEL_COMPLETION_REQUIRED');this.#gateway=gateway;
 }
 async complete(session,wire){
  let active=true,timer,key,owned=false;
  try{
   const started=Date.now(),startedTick=performance.now();let last=started,lastTick=startedTick;
   const live=()=>{
    const wall=Date.now(),tick=performance.now();
    if(!active||!Number.isSafeInteger(started)||started<0||!Number.isFinite(startedTick)||startedTick<0||
     !Number.isSafeInteger(wall)||wall<last||wall-started>=30000||!Number.isFinite(tick)||tick<lastTick||tick-startedTick>=30000)deny();
    last=wall;lastTick=tick;return true;
   };
   live();
   // Wire strings are immutable; validate before any identity/channel lookup.
   const request=validateWire(wire);
   if(!this.#gateway)deny();const port=this.#port??=pinGateway(this.#gateway);port.current();
   const work=async()=>{
    live();const caller=identity(await this.#auth.invoke('authenticate',session));live();port.current();
    // Account partition: a second device/session cannot bypass this instance's
    // concurrency guard. Durable cross-instance quota/replay remains server-side.
    key=caller.accountId;if(this.#busy.has(key))deny();this.#busy.add(key);owned=true;
    const command=Object.freeze({protocol:'imortal-model-completion-command-v1',requestId:randomUUID(),requestDigest:createHash('sha256').update(wire).digest('hex'),request:wire});
    const authorize=async()=>{
     live();const before=identity(await this.#auth.invoke('authenticate',session));if(!live()||fields.some(k=>caller[k]!==before[k]))deny();
     if(await port.invoke('verifyCurrentChannel',caller,command)!==true||!live())deny();
     const after=identity(await this.#auth.invoke('authenticate',session));if(!live()||fields.some(k=>caller[k]!==after[k]))deny();return true;
    };
    await authorize();
    const raw=await port.invoke('executeModelCompletion',caller,command,Object.freeze({authorize}));
    live();await authorize();
    const result=publicReply(raw);
    if(!result||Object.keys(result).sort().join(',')!=='caller,data,protocol,requestDigest,requestId'||result.protocol!=='imortal-model-completion-result-v1'||result.requestId!==command.requestId||result.requestDigest!==command.requestDigest)deny();
    const recipient=identity(result.caller);if(fields.some(k=>recipient[k]!==caller[k]))deny();
    const data=result.data;
    if(!data||Object.keys(data).join(',')!=='choices'||!Array.isArray(data.choices)||data.choices.length!==1||Buffer.byteLength(JSON.stringify(data))>65536)deny();
    const choice=data.choices[0];if(!choice||Object.keys(choice).join(',')!=='message'||!choice.message||Array.isArray(choice.message)||Object.keys(choice.message).some(k=>!['role','content','tool_calls'].includes(k))||choice.message.role!=='assistant')deny();
    const message=choice.message;
    if(!(typeof message.content==='string'||message.content===null)||typeof message.content==='string'&&message.content.length>12000)deny();
    if(message.tool_calls!==undefined){if(request.purpose==='proposal')deny();validateModelCalls(message.tool_calls);}
    if(!message.tool_calls&&(typeof message.content!=='string'||!message.content.trim()))deny();
    const output=publicToolData(data);live();
    return output; // Detached bounded model data; never authority.
   };
   return await Promise.race([work(),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('PROTECTED_MODEL_COMPLETION_REQUIRED')),30000);})]);
  }catch{deny();}
  finally{active=false;clearTimeout(timer);if(owned)this.#busy.delete(key);}
 }
}
