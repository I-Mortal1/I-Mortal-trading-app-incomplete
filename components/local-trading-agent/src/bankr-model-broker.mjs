import {types} from 'node:util';
import {bankrAccessError} from './bankr-access.mjs';
import {readBoundedResponseBytes} from './I_Mortal-bounded-response.mjs';
import {validateModelToolHistory} from './model-tool-history.mjs';
import {conversationTools} from './I_Mortal-model-tool-definitions.mjs';
import {validateModelCalls,publicToolData,validateModelMessageData} from './llm-auth-boundary.mjs';

// Additional known-credential echo guard inside the trusted broker only.
// This is not arbitrary-secret detection or proof of runtime isolation.
function credentialEcho(text,credential){
 const bytes=Buffer.from(credential,'utf8');
 try{
  return [...new Set([credential,bytes.toString('base64'),bytes.toString('base64url'),
   bytes.toString('hex'),bytes.toString('hex').toUpperCase(),encodeURIComponent(credential)])]
   .some(value=>text.includes(value));
 }finally{bytes.fill(0);}
}

// Trusted credential broker ONLY. Deploy outside the untrusted conversation
// process. A local fixture is not a production isolation/attestation boundary.
// Accept canonical bounded wire data; never accept URLs, headers, paths or tools
// with executable callbacks. No filesystem, shell or environment capabilities.
function brokerConfigurationData(value,allowed,required){
 if(value===null||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))throw Error('BANKR_CONFIGURATION_REQUIRED');
 const descriptors=Object.getOwnPropertyDescriptors(value),names=Reflect.ownKeys(descriptors);
 if(names.some(name=>typeof name!=='string'||!allowed.includes(name))||required.some(name=>!Object.hasOwn(descriptors,name))||names.some(name=>!Object.hasOwn(descriptors[name],'value')||!descriptors[name].enumerable))throw Error('BANKR_CONFIGURATION_REQUIRED');
 const result=Object.create(null);
 for(const name of names)Object.defineProperty(result,name,{value:descriptors[name].value,enumerable:true});
 return Object.freeze(result);
}
export function createBankrModelBroker(options){
 const names=['authorizeSession','resolveCredential','model','privacy','fetchImpl'];
 const data=brokerConfigurationData(options,names,names.filter(name=>name!=='privacy'));
 const {authorizeSession,resolveCredential,model,fetchImpl}=data,privacy=data.privacy===undefined?'private':data.privacy;
 if([fetchImpl,authorizeSession,resolveCredential].some(port=>typeof port!=='function'||types.isProxy(port))||typeof model!=='string'||!model||!['private','zdr'].includes(privacy))throw Error('BANKR_CONFIGURATION_REQUIRED');
 const current=async session=>{try{if(await authorizeSession(session)===true)return;}catch{}throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');};
 return async function complete(session,wire,authorize=null){
  if(authorize!==null&&typeof authorize!=='function')throw Error('PROTECTED_MODEL_COMPLETION_REQUIRED');
  const active=async()=>{for(const phase of [0,1]){if(authorize!==null){try{if(await authorize()!==true)throw Error();}catch{throw Error('PROTECTED_MODEL_COMPLETION_REQUIRED');}}if(phase===0)await current(session);}};
  let request;
  try{
   if(typeof wire!=='string'||Buffer.byteLength(wire)>196608)throw Error();
   request=JSON.parse(wire);
   if(!request||Array.isArray(request)||JSON.stringify(request)!==wire||Object.keys(request).sort().join(',')!=='messages,model,privacy,purpose'||request.model!==model||request.privacy!==privacy||!['conversation','proposal'].includes(request.purpose))throw Error();
   if(!Array.isArray(request.messages)||request.messages.length<2||request.messages.length>64)throw Error();
   for(const [i,message] of request.messages.entries()){
    if(!message||Array.isArray(message)||!['system','user','assistant','tool'].includes(message.role)||(message.role==='system')!==(i===0))throw Error();
    const allowed=message.role==='tool'?['role','tool_call_id','content']:message.role==='assistant'?['role','content','tool_calls']:['role','content'];
    if(Object.keys(message).some(k=>!allowed.includes(k))||!Object.hasOwn(message,'content')||(message.content!==null&&typeof message.content!=='string'))throw Error();
    if(message.role!=='assistant'&&typeof message.content!=='string'||message.role==='tool'&&(typeof message.tool_call_id!=='string'||!message.tool_call_id||message.tool_call_id.length>128))throw Error();
    validateModelMessageData(message);
   }
   if(request.purpose==='proposal'&&(request.messages.length!==2||request.messages[1].role!=='user'))throw Error();
   validateModelToolHistory(request.messages);
  }catch{throw Error('MODEL_COMPLETION_REQUEST_INVALID');}
  await active();
  let credential;try{credential=await resolveCredential(session);}catch{throw Error('BANKR_CONFIGURATION_REQUIRED');}
  if(typeof credential!=='string'||credential.length>4096||!/^bk_[a-z0-9_-]{12,}$/i.test(credential))throw Error('BANKR_CONFIGURATION_REQUIRED');
  // Provider authentication is a transport header, never prompt/tool content.
  if(credentialEcho(JSON.stringify(request.messages),credential))throw Error('MODEL_COMPLETION_REQUEST_INVALID');
  await active();
  const proposal=request.purpose==='proposal',body={model,privacy,stream:false,max_tokens:proposal?400:1600,messages:request.messages,...(proposal?{temperature:0}:{tools:conversationTools,tool_choice:'auto'})};
  let response;
  try{response=await fetchImpl('https://llm.bankr.bot/v1/chat/completions',{method:'POST',redirect:'error',signal:AbortSignal.timeout(30000),headers:{'Content-Type':'application/json','X-API-Key':credential},body:JSON.stringify(body)});}catch{throw Error('BANKR_UNAVAILABLE');}
  if(!response.ok)throw await bankrAccessError(response);
  const maximum=proposal?32768:65536,error=proposal?'CHAT_PLAN_INVALID':'BANKR_UNAVAILABLE';
  let bytes;
  try{bytes=await readBoundedResponseBytes(response,{maximum});}catch{throw Error(error);}
  let data;try{
   const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
   if(credentialEcho(text,credential))throw Error();
   data=JSON.parse(text);
   // Parsing normalizes JSON escapes that could hide a literal credential.
   if(credentialEcho(JSON.stringify(data),credential))throw Error();
  }catch{throw Error(error);}
  await active();
  // Project before returning anything from the protected broker. Provider IDs,
  // account metadata, reasoning/debug fields and unknown fields never become
  // model data. Allowed text still remains untrusted and requires inspection.
  try{
   if(!data||!Array.isArray(data.choices)||data.choices.length!==1)throw Error();
   const source=data.choices[0]?.message;
   if(!source||source.role!=='assistant'||!(typeof source.content==='string'||source.content===null||source.content===undefined&&source.tool_calls!==undefined)||
    typeof source.content==='string'&&source.content.length>12000)throw Error();
   const message={role:'assistant',content:source.content??null};
   if(source.tool_calls!==undefined){if(proposal)throw Error();message.tool_calls=validateModelCalls(source.tool_calls);}
   if(!message.tool_calls&&(typeof message.content!=='string'||!message.content.trim()))throw Error();
   return publicToolData({choices:[{message}]});
  }catch{throw Error(error);}
 };
}
