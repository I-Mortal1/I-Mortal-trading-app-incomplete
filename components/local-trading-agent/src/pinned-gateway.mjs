import {types} from 'node:util';
const NativePromise=Promise,nativeThen=Promise.prototype.then,promisePrototype=Promise.prototype;
// Method identity protection, not proof of hardware attestation or trust.
export function pinGateway(gateway,names,code){
 const deny=()=>{throw Error(code);};
 function slot(name){
  let owner=gateway;
  for(let depth=0;depth<16&&owner!==null;depth++){
   if((typeof owner!=='object'&&typeof owner!=='function')||types.isProxy(owner))deny();
   const d=Object.getOwnPropertyDescriptor(owner,name);
   if(d){if(!Object.hasOwn(d,'value')||typeof d.value!=='function'||types.isProxy(d.value)||types.isGeneratorFunction(d.value))deny();return {owner,...d};}
   owner=Object.getPrototypeOf(owner);
  }
  deny();
 }
 const pins=new Map(names.map(name=>[name,slot(name)]));
 let retired=false;
 const current=()=>{if(retired)deny();try{for(const [name,pin]of pins){const now=slot(name);if(['owner','value','writable','enumerable','configurable'].some(k=>now[k]!==pin[k]))deny();}}catch{retired=true;deny();}};
 // Do not assimilate arbitrary thenables before the caller's typed decoder.
 // This software boundary cannot interrupt a blocking callback or establish trust.
 const invalidResult=()=>{retired=true;deny();};
 function ordinaryResult(value){
  if(value===null||(typeof value!=='object'&&typeof value!=='function'))return value;
  let owner=value;
  for(let depth=0;owner!==null&&depth<16;depth++){
   if(types.isProxy(owner)||Object.getOwnPropertyDescriptor(owner,'then'))invalidResult();
   owner=Object.getPrototypeOf(owner);
  }
  if(owner!==null)invalidResult();return value;
 }
 function ordinaryPromise(value){
  if(types.isProxy(value)||Object.getPrototypeOf(value)!==promisePrototype)invalidResult();
  for(const key of Reflect.ownKeys(value)){
   const descriptor=Object.getOwnPropertyDescriptor(value,key);
   if(typeof key!=='symbol'||!Object.hasOwn(descriptor,'value'))invalidResult();
  }
 }
 return Object.freeze({current,invoke(name,...args){
  return new NativePromise((resolve,reject)=>{
   const fail=error=>{try{current();reject(error);}catch(drift){reject(drift);}};
   const finish=value=>{try{current();ordinaryResult(value);current();resolve(value);}catch(error){reject(error);}};
   try{
    current();const pin=pins.get(name);if(!pin)deny();
    const result=Reflect.apply(pin.value,gateway,args);
    if(types.isProxy(result))invalidResult();
    if(types.isPromise(result)){ordinaryPromise(result);Reflect.apply(nativeThen,result,[finish,fail]);}
    else finish(result);
   }catch(error){fail(error);}
  });
 }});
}
