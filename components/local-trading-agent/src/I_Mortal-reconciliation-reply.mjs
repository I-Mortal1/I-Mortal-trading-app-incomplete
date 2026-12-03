// Minimal decoded provider wire results; syntax is not independent RPC trust.
import {types} from 'node:util';
const deny=()=>{throw Error('UNVERIFIED_EXECUTION_RECEIPT');};
const hash=value=>typeof value==='string'&&value.length===66&&/^0x[\da-fA-F]{64}$/.exec(value)?.[0]===value;
function record(value,fields){
 if(!value||typeof value!=='object'||types.isProxy(value))deny();
 const prototype=Object.getPrototypeOf(value);
 if(prototype!==Object.prototype&&prototype!==null)deny();
 const keys=Reflect.ownKeys(value),result=Object.create(null);
 if(keys.length!==fields.length)deny();
 for(const key of keys){
  if(typeof key!=='string'||!fields.includes(key))deny();
  const descriptor=Object.getOwnPropertyDescriptor(value,key);
  if(!descriptor.enumerable||!Object.hasOwn(descriptor,'value'))deny();
  result[key]=descriptor.value;
 }
 return result;
}
function snapshotExecutionJournal(value,states){
 const result=record(value,['request_id','account','device','session','plan_digest','state','chain','signer','nonce','tx_hash']);
 for(const key of ['request_id','account','device','session'])
  if(typeof result[key]!=='string'||/^[A-Za-z0-9_.:-]{1,160}$/.exec(result[key])?.[0]!==result[key])deny();
 if(typeof result.plan_digest!=='string'||/^[a-f0-9]{64}$/.exec(result.plan_digest)?.[0]!==result.plan_digest||
    !states.includes(result.state)||
    typeof result.chain!=='string'||/^[1-9]\d{0,15}$/.exec(result.chain)?.[0]!==result.chain||
    typeof result.signer!=='string'||/^0x[\da-f]{40}$/.exec(result.signer)?.[0]!==result.signer||
    !Number.isSafeInteger(result.nonce)||result.nonce<0||!hash(result.tx_hash))deny();
 return Object.freeze(result);
}
export function snapshotManualReconciliationJournal(value){
 return snapshotExecutionJournal(value,['pending','uncertain','broadcasting','confirmed','failed']);
}
export function snapshotManualSignedJournal(value){
 return snapshotExecutionJournal(value,['signed']);
}
export async function decodeManualReconciliationOperation(operation,kind){
 if(!['network','receipt','head','block','code'].includes(kind)||types.isProxy(operation))deny();
 if(types.isPromise(operation)){
  if(Object.getPrototypeOf(operation)!==Promise.prototype||Reflect.ownKeys(operation).some(key=>typeof key==='string'))deny();
  operation=await operation;
 }
 // A protected producer must decode before resolving its own Promise. Hooks
 // already run inside that producer cannot be undone here.
 if(kind==='code'){
  if(typeof operation!=='string'||operation.length>2097154||operation.length<2||operation.length%2!==0||/^0x[\da-fA-F]*$/.exec(operation)?.[0]!==operation)deny();
  return operation;
 }
 if(kind==='head'){
  if(typeof operation!=='number'||!Number.isSafeInteger(operation)||operation<0)deny();
  return operation;
 }
 if(operation===null&&(kind==='receipt'||kind==='block'))return null;
 const result=record(operation,kind==='network'?['chainId']:kind==='receipt'?['hash','blockHash','blockNumber','status']:['hash']);
 if(kind==='network'){
  const value=result.chainId;
  if(typeof value==='number'){
   if(!Number.isSafeInteger(value)||value<=0)deny();
   result.chainId=String(value);
  }else if(typeof value!=='string'||value.length>16||/^[1-9]\d{0,15}$/.exec(value)?.[0]!==value||BigInt(value)>BigInt(Number.MAX_SAFE_INTEGER))deny();
 }else{
  if(!hash(result.hash))deny();result.hash=result.hash.toLowerCase();
  if(kind==='receipt'){
   if(!hash(result.blockHash)||!Number.isSafeInteger(result.blockNumber)||result.blockNumber<0||result.status!==0&&result.status!==1)deny();
   result.blockHash=result.blockHash.toLowerCase();
  }
 }
 return Object.freeze(result);
}
