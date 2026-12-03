import {types as utilTypes} from 'node:util';

// Call only after rejecting proxies. Enumerating keys still allocates a key list;
// reject excessive width before allocating a descriptor object for every key.
function boundedDescriptors(value,limit,fail){
 const keys=Reflect.ownKeys(value);
 if(keys.length>limit)fail();
 return Object.getOwnPropertyDescriptors(value);
}

// The agent pipe has no caller-supplied origin or native session. Reuse the
// bounded wire copier with a fixed internal label, never a network endpoint.
export function snapshotAgentEnvelope(input){
 const fail=()=>{throw Error('INVALID_NATIVE_REQUEST');};
 if(!input||typeof input!=='object'||utilTypes.isProxy(input)||![Object.prototype,null].includes(Object.getPrototypeOf(input)))fail();
 const fields=boundedDescriptors(input,1,fail);
 if(Reflect.ownKeys(fields).length!==1||!Object.hasOwn(fields,'message')||!fields.message.enumerable||!Object.hasOwn(fields.message,'value'))fail();
 const snapshot=snapshotNativeEnvelope({sourceOrigin:'https://local-agent.invalid',message:fields.message.value});
 return Object.freeze({message:snapshot.message});
}

// Wire data only. This does not authorize a request, inspect secrets, sandbox a
// worker or copy the trusted native session handle into customer/model data.
export function snapshotNativeEnvelope(input,{allowSession=false}={}){
 const fail=()=>{throw Error('INVALID_NATIVE_REQUEST');};
 const plain=value=>value&&typeof value==='object'&&!utilTypes.isProxy(value)&&
  [Object.prototype,null].includes(Object.getPrototypeOf(value));
 if(!plain(input))fail();
 const fields=boundedDescriptors(input,allowSession?3:2,fail),keys=Reflect.ownKeys(fields);
 const allowed=allowSession?['sourceOrigin','message','session']:['sourceOrigin','message'];
 if(keys.some(k=>!allowed.includes(k)||!fields[k].enumerable||!Object.hasOwn(fields[k],'value'))||
  !Object.hasOwn(fields,'sourceOrigin')||!Object.hasOwn(fields,'message')||typeof fields.sourceOrigin.value!=='string')fail();
 // Reject impossible wire lengths before cloning or serializing the message.
 // UTF-16 length is a cheap lower bound; UTF-8 and escaped JSON remain checked.
 const sourceOrigin=fields.sourceOrigin.value;
 if(sourceOrigin.length>32768||Buffer.byteLength(sourceOrigin)>32768)fail();
 let nodes=0,bytes=0;const active=new Set();
 function copy(value,depth){
  if(++nodes>4096||depth>24)fail();
  if(value===null||typeof value==='boolean')return value;
  if(typeof value==='number'){if(!Number.isFinite(value))fail();return value;}
  if(typeof value==='string'){if(value.length>32768)fail();bytes+=Buffer.byteLength(value);if(bytes>32768)fail();return value;}
  if(!value||typeof value!=='object'||utilTypes.isProxy(value)||active.has(value))fail();
  const array=Array.isArray(value);
  if(array?Object.getPrototypeOf(value)!==Array.prototype:!plain(value))fail();
  const descriptors=boundedDescriptors(value,4096,fail),own=Reflect.ownKeys(descriptors);
  const length=array?descriptors.length.value:0;
  if(own.length>4096||array&&(length>4096||own.length!==length+1))fail();
  active.add(value);const out=array?[]:{};
  for(const key of own){
   if(typeof key!=='string')fail();
   const entry=descriptors[key];if(!Object.hasOwn(entry,'value'))fail();
   if(array&&key==='length')continue;
   if(!entry.enumerable||['__proto__','constructor','prototype'].includes(key)||
    array&&(!/^(?:0|[1-9]\d*)$/.test(key)||Number(key)>=length))fail();
   if(key.length>32768)fail();bytes+=Buffer.byteLength(key);if(bytes>32768)fail();
   // JSON object serialization omits undefined optional fields. Arrays remain
   // dense wire arrays; undefined elements are not accepted as implicit nulls.
   if(entry.value===undefined&&!array)continue;
   Object.defineProperty(out,key,{value:copy(entry.value,depth+1),enumerable:true});
  }
  active.delete(value);return Object.freeze(out);
 }
 const message=copy(fields.message.value,0);
 if(!plain(message))fail();
 if(Object.hasOwn(message,'payload')&&!plain(message.payload))fail();
 if(Buffer.byteLength(JSON.stringify({sourceOrigin,message}))>32768)fail();
 return Object.freeze({sourceOrigin,message,...(allowSession&&Object.hasOwn(fields,'session')?{session:fields.session.value}:{})});
}
