import {types} from 'node:util';
const publicFailures=new Set(['INVALID_NATIVE_WORKER_CONFIGURATION','INVALID_NATIVE_REQUEST',
 'NATIVE_REQUEST_TOO_LARGE','INCOMPLETE_NATIVE_REQUEST','NATIVE_REPLY_TOO_LARGE',
 'NATIVE_PUBLIC_REPLY_REQUIRED','INVALID_NATIVE_PROOF_REPLY','INCOMPLETE_NATIVE_PROOF',
 'NATIVE_OUTPUT_FAILED','NATIVE_OUTPUT_CLOSED','NATIVE_OUTPUT_DEADLINE','NATIVE_OUTPUT_QUEUE_FULL',
 'NATIVE_PIPE_RETIRED','NATIVE_REQUEST_DEADLINE','NATIVE_WORKER_ABORTED','NATIVE_HOST_INTEGRATION_REQUIRED',
 'DEVICE_ENROLLMENT_REQUIRED','DEVICE_PROOF_OF_POSSESSION_FAILED','ONBOARDING_ALREADY_ACTIVE']);
// Discard original error/cause/stack/custom fields. Inspect only a native
// Error's own data descriptor; never coerce arbitrary thrown objects.
export function publicNativeWorkerFailure(error){
 let code='NATIVE_WORKER_FAILED';
 if(!types.isProxy(error)&&types.isNativeError(error)){
  const message=Object.getOwnPropertyDescriptor(error,'message');
  if(message&&Object.hasOwn(message,'value')&&typeof message.value==='string'&&publicFailures.has(message.value))code=message.value;
 }
 return Error(code);
}
// Trusted launcher lifecycle only; no model tool or authorization API. Never
// read or return AbortSignal.reason, which can contain arbitrary private data.
export function watchNativeWorkerAbort(signal,stop){
 let failure=false,reject,attached=false;
 const interrupted=new Promise((_,deny)=>{reject=deny;});interrupted.catch(()=>{});
 const onAbort=()=>{if(failure)return;failure=true;try{stop();}catch{}reject(Error('NATIVE_WORKER_ABORTED'));};
 if(signal!==undefined){
  try{
   if(types.isProxy(signal))throw Error();
   const aborted=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get;
   Reflect.apply(aborted,signal,[]); // Built-in brand check, no caller getters.
   Reflect.apply(EventTarget.prototype.addEventListener,signal,['abort',onAbort,{once:true}]);attached=true;
   if(Reflect.apply(aborted,signal,[]))onAbort();
  }catch{throw Error('INVALID_NATIVE_WORKER_CONFIGURATION');}
 }
 return Object.freeze({interrupted,check(){if(failure)throw Error('NATIVE_WORKER_ABORTED');},close(){
  if(attached){Reflect.apply(EventTarget.prototype.removeEventListener,signal,['abort',onAbort]);attached=false;}
 }});
}
