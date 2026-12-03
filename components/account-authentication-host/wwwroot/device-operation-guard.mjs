// Native composition boundary, not hardware attestation or a browser authority.
// Use only with the guarded native facades below. Validation and clock hooks
// can cancel synchronously; recheck at the actual provider dispatch boundary.
import {requireAcceptedTreasuryJitSigning} from './signing-jit-gate.mjs';
const deviceInvocations=new WeakMap();
export function checkedDevicePort(port,check){
 check();const invocations=deviceInvocations.get(port);
 if(!invocations)throw Error('GUARDED_DEVICE_PORT_REQUIRED');
 return Object.freeze(Object.fromEntries(Object.entries(invocations).map(([name,invoke])=>[name,(...args)=>invoke(check,args)])));
}
// Capture provider data once through descriptors. Re-reading value[name] after
// descriptor validation would invoke a Proxy get trap and create a different
// snapshot from the one that passed shape validation.
export function publicDataSnapshot(value,names){
 if(!value||typeof value!=='object'||Object.getPrototypeOf(value)!==Object.prototype)throw Error('PUBLIC_DATA_SNAPSHOT_REQUIRED');
 const descriptors=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(descriptors);
 if(keys.length!==names.length||keys.some(k=>typeof k!=='string'||!names.includes(k)))throw Error('PUBLIC_DATA_SNAPSHOT_REQUIRED');
 const entries=keys.map(name=>{
  const descriptor=descriptors[name];
  if(!descriptor||!Object.hasOwn(descriptor,'value')||!['string','number','boolean'].includes(typeof descriptor.value))throw Error('PUBLIC_DATA_SNAPSHOT_REQUIRED');
  return [name,descriptor.value];
 });
 return Object.freeze(Object.fromEntries(entries));
}
export function publicDataRows(value){
 if(!Array.isArray(value))throw Error('PUBLIC_DATA_ROWS_REQUIRED');
 const descriptors=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(descriptors),length=descriptors.length;
 if(!length||!Object.hasOwn(length,'value')||!Number.isInteger(length.value)||length.value<0||length.value>128)throw Error('PUBLIC_DATA_ROWS_REQUIRED');
 const names=Array.from({length:length.value},(_,i)=>String(i));
 if(keys.length!==names.length+1||keys.some(k=>k!=='length'&&(typeof k!=='string'||!names.includes(k))))throw Error('PUBLIC_DATA_ROWS_REQUIRED');
 return Object.freeze(names.map(name=>{
  const descriptor=descriptors[name];
  if(!descriptor||!Object.hasOwn(descriptor,'value'))throw Error('PUBLIC_DATA_ROWS_REQUIRED');
  return descriptor.value;
 }));
}
export function publicDataJson(value,names,maxBytes=2048){
 try{
 if(!Number.isSafeInteger(maxBytes)||maxBytes<1||maxBytes>8192)throw Error('PUBLIC_JSON_BOUND_REQUIRED');
 const snapshot=publicDataSnapshot(value,names),plain=Object.create(null);
 for(const name of names){
  const item=snapshot[name];
  if(typeof item==='string'&&item.length>maxBytes||typeof item==='number'&&!Number.isFinite(item))throw Error('PUBLIC_JSON_BOUND_REQUIRED');
  // Null prototype prevents an inherited toJSON hook from participating too.
  Object.defineProperty(plain,name,{value:item,enumerable:true});
 }
 const text=JSON.stringify(plain);
 if(new TextEncoder().encode(text).length>maxBytes)throw Error('PUBLIC_JSON_BOUND_REQUIRED');
 return text;
 }catch{throw Error('PUBLIC_JSON_VALUE_REQUIRED');}
}
const methods={
 native:['approve','prepareDeviceRequest','prepareHostPairing','waitHostPairingApproval','createApprovedHostKey','completeSharedCustodyDevice'],
 authority:['authenticate','listDevices','verifyDeviceRequest','linkDevice','revokeDevice','verifyHostPairingRequest','approveHostPairing','waitHostPairingCompletion','completeHostPairing','createSharedCustodyProposal','awaitSharedCustodyPeer','verifySharedCustodyProposal','joinSharedCustodyProposal','waitSharedCustodyCompletion','listSharedDevices','verifySharedRevocation','revokeSharedDevice'],
 wallets:['enrollRecoveryDevice','revokeDeviceAuthority','revokeSharedDeviceAuthority']
};
const authorityMutations=new Set(['linkDevice','revokeDevice','approveHostPairing','completeHostPairing','createSharedCustodyProposal','joinSharedCustodyProposal','revokeSharedDevice']);
function methodSlot(port,name){
 const chain=[];let owner=port;
 while(owner!==null){
  if(chain.length>=32)throw Error('PROTECTED_DEVICE_PROVIDER_DEPTH_REQUIRED');
  chain.push(owner);const descriptor=Object.getOwnPropertyDescriptor(owner,name);
  if(descriptor){
   if(!Object.hasOwn(descriptor,'value'))throw Error('PROTECTED_DEVICE_DATA_METHOD_REQUIRED');
   return {chain,owner,fn:descriptor.value};
  }
  owner=Object.getPrototypeOf(owner);
 }
 return {chain,owner:null,fn:undefined};
}
// Availability for presentation controllers: never invoke a provider getter.
// Missing required/changed methods make the controller unavailable, not authenticated.
// Optional absent slots are pinned too; later insertion requires recomposition.
export function pinDataMethods(port,names,optionalNames=[]){
 try{
  if(!port||typeof port!=='object'||!Array.isArray(names)||!Array.isArray(optionalNames))return null;
  const all=[...names,...optionalNames];
  if(!all.length||all.length>64||all.some(n=>typeof n!=='string')||new Set(all).size!==all.length)return null;
  const pins=all.map(name=>({name,slot:methodSlot(port,name)}));
  if(pins.some(p=>typeof p.slot.fn!=='function'&&!(optionalNames.includes(p.name)&&p.slot.fn===undefined)))return null;
  const current=()=>{try{return pins.every(p=>{
   const now=methodSlot(port,p.name),old=p.slot;
   return now.fn===old.fn&&now.owner===old.owner&&now.chain.length===old.chain.length&&now.chain.every((node,i)=>node===old.chain[i]);
  });}catch{return false;}};
  return Object.freeze({methods:Object.freeze(Object.fromEntries(pins.map(p=>[p.name,p.slot.fn]))),current});
 }catch{return null;}
}
export function guardDevicePorts(ports){
 const pins=[];const guarded={};
 for(const [name,names] of Object.entries(methods)){
  const port=ports[name];if(!port||typeof port!=='object')throw Error('PROTECTED_DEVICE_PORT_REQUIRED');
  const facade={},invocations={};
  for(const method of names){
   const slot=methodSlot(port,method),fn=slot.fn;pins.push([port,method,slot]);
   if(typeof fn==='function'){
    const invoke=async(check,args)=>{
     verify();check?.();
     if(name==='native'||name==='wallets'||authorityMutations.has(method))requireAcceptedTreasuryJitSigning();
     // Preserve the same check across nested guarded facades, all the way to
     // the original provider. Method-slot inspection can cancel too.
     const inner=deviceInvocations.get(port)?.[method];
     const result=inner?await inner(check,args):await Reflect.apply(fn,port,args);
     verify();check?.();return result;
    };
    invocations[method]=invoke;facade[method]=(...args)=>invoke(null,args);
   }
  }
  deviceInvocations.set(facade,Object.freeze(invocations));
  guarded[name]=Object.freeze(facade);
 }
 function verify(){for(const [port,name,pinned] of pins){
  const slot=methodSlot(port,name);
  if(slot.fn!==pinned.fn||slot.owner!==pinned.owner||slot.chain.length!==pinned.chain.length||slot.chain.some((node,i)=>node!==pinned.chain[i]))throw Error('DEVICE_PROVIDER_CHANGED_RECOMPOSITION_REQUIRED');
 }}
 let active=false;
 function serialize(api){return Object.freeze(Object.fromEntries(Object.entries(api).map(([name,fn])=>[name,async(...args)=>{
  if(active)throw Error('PROTECTED_DEVICE_OPERATION_IN_PROGRESS');
  active=true;try{verify();const result=await Reflect.apply(fn,api,args);verify();return result;}finally{active=false;}
 }])));}
 return Object.freeze({...guarded,serialize});
}
