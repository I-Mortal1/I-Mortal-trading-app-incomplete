// I_Mortal trusted callback coordination, NOT a sandbox or signing authority.
import {types} from 'node:util';
import {performance} from 'node:perf_hooks';
const now=performance.now.bind(performance),NativePromise=Promise,nativeThen=Promise.prototype.then;
const denied=()=>Error('WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN');
function ordinary(value){
 return !types.isProxy(value)&&types.isPromise(value)&&Object.getPrototypeOf(value)===NativePromise.prototype&&Reflect.ownKeys(value).every(key=>typeof key==='symbol'&&Object.hasOwn(Object.getOwnPropertyDescriptor(value,key),'value'));
}
export class I_MortalBoundedOperation {
 #active=true;#deadline;#parent;#pending=new Set();
 constructor(parent){
  this.#parent=parent;
  const deadline=now()+90000;
  this.#deadline=parent===undefined?deadline:Math.min(deadline,parent.#deadline);
 }
 #assertCurrent(){
  if(this.#parent!==undefined)this.#parent.#assertCurrent();
  if(!this.#active||now()>=this.#deadline)throw denied();
 }
 assertCurrent(){this.#assertCurrent();}
 retire(){this.#active=false;for(const fail of [...this.#pending])fail();}
 waitVoid(call){
  const pending=this.wait(()=>{const value=call();if(value!==undefined&&!types.isPromise(value))throw denied();return value;});
  return Reflect.apply(nativeThen,pending,[boxed=>{if(boxed.value!==undefined){this.retire();throw denied();}}]);
 }
 wait(call){
  return new NativePromise((resolve,reject)=>{
   let settled=false,timer;
   const phaseDeadline=Math.min(this.#deadline,now()+15000);
   const finish=(bad,value)=>{
    if(settled)return;settled=true;clearTimeout(timer);this.#pending.delete(fail);
    if(!bad){try{this.assertCurrent();if(now()>=phaseDeadline)throw denied();}catch{bad=true;}}
    if(bad){this.#active=false;reject(denied());}
    // Box provider data: never assimilate an arbitrary returned thenable.
    else resolve(Object.freeze({value}));
   };
   const fail=()=>finish(true);this.#pending.add(fail);
   try{
    this.assertCurrent();timer=setTimeout(fail,Math.max(1,phaseDeadline-now()));
    const value=call();
    if(types.isPromise(value)){
     if(!ordinary(value))throw denied();
     Reflect.apply(nativeThen,value,[item=>finish(false,item),()=>finish(true)]);
    }else finish(false,value);
   }catch{finish(true);}
  });
 }
}
