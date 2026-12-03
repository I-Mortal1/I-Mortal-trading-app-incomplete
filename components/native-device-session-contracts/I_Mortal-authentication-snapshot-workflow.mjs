import {AuthenticationRequestReplayCoordinator} from './I_Mortal-authentication-request-replay.mjs';
import {checkAuthenticationSnapshotSignatures} from './I_Mortal-authentication-snapshot-signatures.mjs';

// I_Mortal trusted-host composition only. No HTTP/model/UI tool is registered.
const fail=()=>{throw new Error('AUTHENTICATION_SNAPSHOT_WORKFLOW_DENIED');};
const sizeOf=Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype),'byteLength').get;
const setBytes=Uint8Array.prototype.set;
const consume=AuthenticationRequestReplayCoordinator.prototype.consume;
const copy=(input,max=4096)=>{
 if(!(input instanceof Uint8Array))fail();const n=sizeOf.call(input);if(n<1||n>max)fail();
 const result=new Uint8Array(n);setBytes.call(result,input);return result;
};
export class AuthenticationSnapshotWorkflow {
 #replay;#registry;#trust;
 constructor(replay,registrySpki,trustSpki){
  if(!(replay instanceof AuthenticationRequestReplayCoordinator))fail();
  this.#replay=replay;this.#registry=copy(registrySpki,91);this.#trust=copy(trustSpki,91);
  if(this.#registry.length!==91||this.#trust.length!==91||this.#registry.every((v,i)=>v===this.#trust[i]))fail();
 }
 async complete(id,expectedDigest,candidateWire,snapshotWire,envelopeWire){
  try{
   let inputs;
   try{inputs=[copy(candidateWire),copy(snapshotWire),copy(envelopeWire)];}catch{/* still burn the valid outstanding attempt below */}
   const request=await consume.call(this.#replay,id,expectedDigest);
   if(!inputs)fail();
   const checked=await checkAuthenticationSnapshotSignatures(...inputs,request,this.#registry,this.#trust);
   // Deliberately omit request bytes, nonce and any transferable capability.
   return Object.freeze({kind:'consumed-signature-checked-snapshot-not-enrollment-authority',
    review:checked.review,expiresAt:checked.expiresAt});
  }catch{fail();}
 }
}
