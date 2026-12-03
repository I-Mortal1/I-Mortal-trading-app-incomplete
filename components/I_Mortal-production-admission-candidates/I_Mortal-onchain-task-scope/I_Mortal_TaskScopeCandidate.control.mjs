// I_Mortal UNSELECTED protected-control-plane metadata encoder only.
// No policy plaintext, proof, credential, key/share, signer or transport input.
// Context must eventually come from independent admission; matching caller echoes
// or computing this PUBLIC digest never authorizes or consumes an operation.
import {types} from 'node:util';
import {AbiCoder,keccak256} from 'ethers';
const protocol='imortal-execution-suspension-v2';
const deny=()=>{throw Error('TASK_CONTROL_SCOPE_INVALID');};
function record(value,fields){
 if(!value||typeof value!=='object'||types.isProxy(value))deny();
 const proto=Object.getPrototypeOf(value);if(proto!==Object.prototype&&proto!==null)deny();
 const keys=Reflect.ownKeys(value);if(keys.length!==fields.length)deny();
 const result=Object.create(null);
 for(const key of keys){
  if(typeof key!=='string'||!fields.includes(key))deny();
  const descriptor=Object.getOwnPropertyDescriptor(value,key);
  if(!descriptor?.enumerable||!Object.hasOwn(descriptor,'value'))deny();
  result[key]=descriptor.value;
 }
 return result;
}
function uint(value,bits,positive=false){
 if(typeof value!=='string'||value.length>(bits===64?20:78)||/^(0|[1-9][0-9]*)$/.exec(value)?.[0]!==value)deny();
 const n=BigInt(value);if(n>=(1n<<BigInt(bits))||positive&&n===0n)deny();return n;
}
function address(value){if(typeof value!=='string'||value.length!==42||!/^0x[0-9a-f]{40}$/.test(value)||/^0x0{40}$/.test(value))deny();}
function hash(value){if(typeof value!=='string'||value.length!==66||!/^0x[0-9a-f]{64}$/.test(value)||/^0x0{64}$/.test(value))deny();}
export function encodeExecutionSuspension(request,context){
 try{
  const s=record(request,['protocol','chainId','gateway','desiredState','controlNonce','issuedAt','expiresAt','policyDigest','policyEpoch']);
  const c=record(context,['chainId','gateway','policyDigest','policyEpoch','nextControlNonce','nowSeconds']);
  if(s.protocol!==protocol||typeof s.desiredState!=='boolean')deny();
  uint(s.chainId,256,true);uint(c.chainId,256,true);address(s.gateway);address(c.gateway);hash(s.policyDigest);hash(c.policyDigest);
  uint(s.controlNonce,256);uint(c.nextControlNonce,256);uint(s.policyEpoch,64,true);uint(c.policyEpoch,64,true);
  const issue=uint(s.issuedAt,64,true),expiry=uint(s.expiresAt,64,true),now=uint(c.nowSeconds,64,true);
  if(issue>now||expiry<=now||expiry<=issue||expiry-issue>60n||s.chainId!==c.chainId||s.gateway!==c.gateway||s.policyDigest!==c.policyDigest||s.policyEpoch!==c.policyEpoch||s.controlNonce!==c.nextControlNonce)deny();
  const operationDigest=keccak256(AbiCoder.defaultAbiCoder().encode(
   ['string','uint256','address','bool','uint256','uint64','uint64','bytes32','uint64'],
   ['I_Mortal:ExecutionSuspension:v2',s.chainId,s.gateway,s.desiredState,s.controlNonce,s.issuedAt,s.expiresAt,s.policyDigest,s.policyEpoch]));
  return Object.freeze({protocol,operationDigest,scope:Object.freeze(s)});
 }catch{deny();}
}
