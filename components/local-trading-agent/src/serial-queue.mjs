// I_Mortal trusted local queue admission only, NOT authorization or a model tool.
import {performance} from 'node:perf_hooks';
import {types} from 'node:util';
const now=performance.now.bind(performance),NativePromise=Promise,nativeThen=Promise.prototype.then,nativeRace=Promise.race;
const codes=new Set(['ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED','SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED','CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED']);
const then=(promise,yes,no)=>Reflect.apply(nativeThen,promise,[yes,no]);
export class I_MortalSerialQueue {
 #tail=new NativePromise(resolve=>resolve());#waiting=0;
 run(code,work){
  if(!codes.has(code)||typeof work!=='function'||types.isProxy(work))return NativePromise.reject(Error('TEE_PROTECTED_EXECUTION_UNCERTAIN'));
  if(this.#waiting>=32)return NativePromise.reject(Error(code));
  this.#waiting++;let expired=false,started=false,timer,rejectWait;
  const deadline=now()+15000,denied=()=>Error(code),waiting=new NativePromise((yes,no)=>{rejectWait=no;});
  then(waiting,undefined,()=>{});
  const expire=()=>{if(started||expired)return;expired=true;clearTimeout(timer);rejectWait(denied());};
  timer=setTimeout(expire,15000);
  const operation=then(this.#tail,()=>{
   this.#waiting--;clearTimeout(timer);
   if(expired||now()>=deadline){expire();throw denied();}
   started=true;return work();
  });
  // Expired callers retain their bounded slot until the underlying chain drains.
  // Do not release serialization while a preceding operation is still active.
  this.#tail=then(operation,()=>{},()=>{});
  return Reflect.apply(nativeRace,NativePromise,[[operation,waiting]]);
 }
}
