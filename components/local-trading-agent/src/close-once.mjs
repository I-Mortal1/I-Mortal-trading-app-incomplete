// I_Mortal trusted lifecycle coordination only. Never expose these callbacks as
// model tools, credential resolvers or authorization/attestation capabilities.
import {types} from 'node:util';
import {performance} from 'node:perf_hooks';
const NativePromise=Promise,nativeThen=Promise.prototype.then;
const uncertain=()=>Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
function callbacks(value){
 if(types.isProxy(value)||!Array.isArray(value)||Object.getPrototypeOf(value)!==Array.prototype)throw uncertain();
 const fields=Object.getOwnPropertyDescriptors(value),length=fields.length.value;
 if(Reflect.ownKeys(fields).length!==length+1)throw uncertain();
 const result=[];
 for(let i=0;i<length;i++){
  const field=fields[i];if(!field?.enumerable||!Object.hasOwn(field,'value')||typeof field.value!=='function'||types.isProxy(field.value))throw uncertain();
  result.push(field.value);
 }
 return result;
}
function ordinaryPromise(value){
 if(types.isProxy(value)||!types.isPromise(value)||Object.getPrototypeOf(value)!==NativePromise.prototype)return false;
 // Node async-local state uses symbol data slots. Never read their values or
 // accept own string properties (then/constructor accessors, for example).
 return Reflect.ownKeys(value).every(key=>typeof key==='symbol'&&Object.hasOwn(Object.getOwnPropertyDescriptor(value,key),'value'));
}
export class I_MortalCloseOnce {
 #result=null;
 run(ports){
  if(this.#result)return this.#result;
  let resolve,reject;
  const result=new NativePromise((yes,no)=>{resolve=yes;reject=no;});this.#result=result;
  // Observe immediately; awaiting callers still receive the fixed rejection.
  Reflect.apply(nativeThen,result,[undefined,()=>{}]);
  let retire,disconnect,plan,finalize;
  try{
   if(!ports||typeof ports!=='object'||types.isProxy(ports)||![Object.prototype,null].includes(Object.getPrototypeOf(ports)))throw uncertain();
   const fields=Object.getOwnPropertyDescriptors(ports),keys=Reflect.ownKeys(fields);
   if(keys.length!==3||keys.some(key=>!['retire','disconnect','finalize'].includes(key)||!fields[key].enumerable||!Object.hasOwn(fields[key],'value')))throw uncertain();
   retire=callbacks(fields.retire.value);plan=fields.disconnect.value;finalize=fields.finalize.value;
   if(typeof plan!=='function'||types.isProxy(plan)||typeof finalize!=='function'||types.isProxy(finalize))throw uncertain();
  }catch{reject(uncertain());return result;}
  let failed=false,finished=false,remaining=0;
  const deadline=performance.now()+5000;
  const finish=()=>{
   if(finished)return;finished=true;clearTimeout(timer);
   if(performance.now()>deadline)failed=true;
   try{const value=finalize();if(value!==undefined){failed=true;if(ordinaryPromise(value))Reflect.apply(nativeThen,value,[()=>{},()=>{}]);}}catch{failed=true;}
   if(performance.now()>deadline)failed=true;
   if(failed)reject(uncertain());else resolve();
  };
  const timer=setTimeout(()=>{failed=true;finish();},5000);
  // Retirement is synchronous and all callbacks run even if one fails.
  for(const call of retire){try{const value=call();if(value!==undefined){failed=true;if(ordinaryPromise(value))Reflect.apply(nativeThen,value,[()=>{},()=>{}]);}}catch{failed=true;}}
  if(finished)return result;
  try{disconnect=callbacks(plan());remaining=disconnect.length;}catch{failed=true;finish();return result;}
  const done=bad=>{if(finished)return;if(bad)failed=true;if(--remaining===0)finish();};
  // Launch every one-shot disconnect; a hung first connection cannot prevent
  // local admission removal for the others. Never assimilate foreign thenables.
  for(const call of disconnect){
   try{const value=call();if(value===undefined)done(false);else if(ordinaryPromise(value))Reflect.apply(nativeThen,value,[()=>done(false),()=>done(true)]);else done(true);}
   catch{done(true);}
  }
  if(remaining===0)finish();
  return result;
 }
}
