// Public encoding only. Trusted native composition must validate deployed code,
// immutable recipients/signer, current fee grant and canonical final fill proof.
// This module has no private-key, signing, broadcast, URL or approval fallback.
import {Interface,TypedDataEncoder,getAddress} from 'ethers';
const USDC='0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const spec='wallet:address,authorizationVersion:uint256,venueRef:bytes32,sourceAccountRef:bytes32,orderRef:bytes32,receiptDigest:bytes32,agentGrantRef:bytes32,agentExecutionDigest:bytes32,gasReimbursement:uint256,providerCost:uint256,completedAt:uint64,validAfter:uint64,deadline:uint64';
export const feeQuoteTypes=Object.freeze({CompletedTradeFee:Object.freeze(spec.split(',').map(f=>{const[name,type]=f.split(':');return Object.freeze({name,type});}))});
const address=x=>{const a=getAddress(x);if(/^0x0{40}$/i.test(a))throw Error('FEE_ADDRESS_REQUIRED');return a;};
const uint=x=>{if(typeof x!=='string'||!/^(0|[1-9][0-9]{0,77})$/.test(x)||BigInt(x)>=2n**256n)throw Error('FEE_ATOMIC_UNITS_REQUIRED');return BigInt(x);};
export function buildFeeAuthorization({collector,maximumCharges,expiresAt,now}){
 if(!Number.isSafeInteger(now)||now<0||!Number.isSafeInteger(expiresAt)||expiresAt<=now||expiresAt>now+186*86400||!Number.isInteger(maximumCharges)||maximumCharges<1||maximumCharges>1000000)throw Error('BOUNDED_FEE_AUTHORIZATION_REQUIRED');
 const target=address(collector),gross=(50000n*BigInt(maximumCharges)).toString();
 return {chainId:8453,asset:USDC,maximumGrossUnits:gross,maximumCharges,expiresAt,
  requiresExplicitUserApproval:true,calls:[
   {to:USDC,value:'0',data:new Interface(['function approve(address,uint256) returns(bool)']).encodeFunctionData('approve',[target,gross])},
   {to:target,value:'0',data:new Interface(['function authorize(uint32,uint64)']).encodeFunctionData('authorize',[maximumCharges,expiresAt])}],
  note:'Two exact wallet calls; each requires the existing protected device-approval/TEE path. This is not an atomic batch or an issued grant.'};
}
export function buildCompletedTradeFeePermit({collector,quote,now}){
 if(!quote||Object.getPrototypeOf(quote)!==Object.prototype||Object.keys(quote).sort().join(',')!==feeQuoteTypes.CompletedTradeFee.map(x=>x.name).sort().join(','))throw Error('EXACT_FEE_QUOTE_REQUIRED');
 const q=structuredClone(quote);q.wallet=address(q.wallet);
 for(const k of ['venueRef','sourceAccountRef','orderRef','receiptDigest','agentGrantRef','agentExecutionDigest'])if(!/^0x[0-9a-f]{64}$/.test(q[k])||/^0x0{64}$/.test(q[k]))throw Error('CANONICAL_COMPLETED_ORDER_REQUIRED');
 if(uint(q.authorizationVersion)===0n)throw Error('CURRENT_FEE_AUTHORIZATION_REQUIRED');
 const gas=uint(q.gasReimbursement),provider=uint(q.providerCost);if(gas+provider>=50000n)throw Error('FEE_COST_EXCEEDS_GROSS_CAP');
 for(const k of ['completedAt','validAfter','deadline'])if(!Number.isSafeInteger(q[k])||q[k]<1)throw Error('BOUNDED_FEE_QUOTE_TIME_REQUIRED');
 if(!Number.isSafeInteger(now)||q.completedAt>q.validAfter||q.validAfter>now||q.deadline<=now||q.deadline>q.validAfter+120)throw Error('BOUNDED_FEE_QUOTE_TIME_REQUIRED');
 const domain={name:'I-Mortal Completed Trade Fee',version:'2',chainId:8453,verifyingContract:address(collector)};
 return {digest:TypedDataEncoder.hash(domain,feeQuoteTypes,q),domain,types:feeQuoteTypes,value:q,
  asset:USDC,grossUnits:'50000',treasuryUnits:(50000n-gas-provider).toString(),additionalUserGasDebitUnits:'0',signingPerformed:false};
}
