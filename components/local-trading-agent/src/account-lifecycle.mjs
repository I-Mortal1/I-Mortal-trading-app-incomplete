// I_Mortal trusted process-local lifecycle fence; never signing authority.
import {types} from 'node:util';
import {I_MortalCloseOnce} from './close-once.mjs';
function scope(caller){
 if(!caller||typeof caller!=='object'||types.isProxy(caller))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
 const values=['accountId','agentId'].map(key=>{
  const field=Object.getOwnPropertyDescriptor(caller,key);
  if(!field||!Object.hasOwn(field,'value')||typeof field.value!=='string'||!field.value||field.value.length>2048)throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
  return field.value;
 });
 return JSON.stringify(values);
}
export class I_MortalAccountLifecycle {
 #states=new Map();#tickets=new WeakMap();
 #state(caller){const key=scope(caller);if(!this.#states.has(key))this.#states.set(key,{epoch:Object.freeze({}),stopping:false,result:null});return this.#states.get(key);}
 begin(caller){
  const state=this.#state(caller);if(state.stopping)throw Error('TRADING_STOPPED');
  state.result=null;const ticket=Object.freeze({});this.#tickets.set(ticket,{state,epoch:state.epoch});return ticket;
 }
 observe(caller){
  const state=this.#state(caller);if(state.stopping)throw Error('TRADING_STOPPED');
  const ticket=Object.freeze({});this.#tickets.set(ticket,{state,epoch:state.epoch});return ticket;
 }
 current(ticket){const entry=this.#tickets.get(ticket);return !!entry&&!entry.state.stopping&&entry.state.epoch===entry.epoch;}
 stop(caller,ports){
  const state=this.#state(caller);if(state.result)return state.result;
  state.epoch=Object.freeze({});state.stopping=true;
  // Install latch before invoking trusted callbacks, including reentrant stop.
  let resolve,reject;const result=new Promise((yes,no)=>{resolve=yes;reject=no;});
  state.result=result;result.catch(()=>{});
  // Uncertain cleanup keeps this scope fenced. No automatic begin/retry or
  // late completion may reopen it; independent durable reconciliation remains
  // required before a production recovery path can be accepted.
  new I_MortalCloseOnce().run(ports).then(()=>{state.stopping=false;resolve();},()=>{reject(Error('TEE_PROTECTED_EXECUTION_UNCERTAIN'));});
  return result;
 }
}
