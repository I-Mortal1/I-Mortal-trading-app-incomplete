export {normalizeEvmEnvelope,verifyEvmSignedEnvelope} from './I_Mortal-evm-signing-envelope.mjs';
import {getAddress} from 'ethers';
import {types} from 'node:util';
import {requireAcceptedTreasuryJitSigning} from './treasury-jit-signing.mjs';
const uuid=/^[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}$/i;
const invalid=()=>{throw Error('ONECLAW_SIGNER_CONFIGURATION_REQUIRED');};
function dataRecord(value,allowed){
 if(!value||typeof value!=='object'||types.isProxy(value))invalid();
 const prototype=Object.getPrototypeOf(value);
 if(prototype!==Object.prototype&&prototype!==null)invalid();
 const names=Reflect.ownKeys(value);
 if(names.length>allowed.length||names.some(name=>typeof name!=='string'||!allowed.includes(name)))invalid();
 const result=Object.create(null);
 for(const name of names){
  const descriptor=Object.getOwnPropertyDescriptor(value,name);
  if(!descriptor.enumerable||!Object.hasOwn(descriptor,'value'))invalid();
  result[name]=descriptor.value;
 }
 return result;
}
const callable=value=>typeof value==='function'&&!types.isProxy(value);
function methodPresent(value,name){
 if(!value||!['object','function'].includes(typeof value)||types.isProxy(value))return false;
 for(let owner=value,depth=0;owner&&depth<16;depth++){
  if(types.isProxy(owner))return false;
  const descriptor=Object.getOwnPropertyDescriptor(owner,name);
  if(descriptor)return Object.hasOwn(descriptor,'value')&&callable(descriptor.value);
  owner=Object.getPrototypeOf(owner);
 }
 return false;
}

// Retired compatibility adapter: configuration validation only, never signing.
// No credential resolver, authorization callback or transport is retained/invoked.
export class OneClawEvmSignOnly{
 constructor(options){
  const ports=dataRecord(options,['configuration','resolveAgentCredential','resolveAuthorization','journal','nativeHost','fetchImpl']);
  const c=dataRecord(ports.configuration,['agentId','signerAddress','chainId','signingKeyPath','accountId','ownerDeviceId']);
  if(typeof c.agentId!=='string'||!uuid.test(c.agentId)||
     !['accountId','ownerDeviceId'].every(name=>typeof c[name]==='string'&&/^[A-Za-z0-9_.:-]{1,128}$/.test(c[name]))||
     typeof c.signingKeyPath!=='string'||c.signingKeyPath.length>256||
     !/^agents\/[\da-f-]{36}\/chains\/[a-z0-9_-]+\/private_key$/.test(c.signingKeyPath)||!c.signingKeyPath.startsWith('agents/'+c.agentId+'/chains/')||
     typeof c.signerAddress!=='string'||c.signerAddress.length!==42||
     !callable(ports.resolveAgentCredential)||!callable(ports.resolveAuthorization)||
     !methodPresent(ports.journal,'read')||!methodPresent(ports.journal,'transition'))invalid();
  const chain=typeof c.chainId==='string'?c.chainId:
   typeof c.chainId==='number'&&Number.isSafeInteger(c.chainId)?String(c.chainId):null;
  if(chain===null||!/^[1-9]\d{0,15}$/.test(chain))invalid();
  let address;try{address=getAddress(c.signerAddress);}catch{invalid();}
  if(/^0x0{40}$/i.test(address))invalid();
 }
 // I_Mortal permanent retirement of the legacy single-provider credential path.
 // Neither a future outer-gate change nor a caller-controlled host flag may
 // restore it. A separately reviewed nonexportable threshold adapter is required.
 async sign(_args){
  requireAcceptedTreasuryJitSigning();
  throw Error('TEE_PROTECTED_EXECUTION_REQUIRED');
 }
}
