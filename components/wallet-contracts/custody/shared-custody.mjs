// Exact public-only intents. Native hardware signs SHA256(signingBytes); never
// accept private keys, seeds or encoded credential blobs in this builder.
import {TypedDataEncoder,getAddress} from 'ethers';
const shapes={
 SharedWithdrawal:'token:address,recipient:address,amount:uint256,epoch:uint256,nonce:uint256,deadline:uint256',
 SharedAgentGrant:'id:bytes32,adapter:address,codeHash:bytes32,tokenIn:address,tokenOut:address,perTrade:uint128,budget:uint128,validUntil:uint64,minimumRateX18:uint256,epoch:uint256,nonce:uint256,deadline:uint256',
 SharedControl:'action:bytes32,id:bytes32,epoch:uint256,nonce:uint256,deadline:uint256',
 SharedRecovery:'target:uint8,x:bytes32,y:bytes32,epoch:uint256,nonce:uint256,deadline:uint256,policyDigest:bytes32',
 FinishSharedRecovery:'id:bytes32,epoch:uint256,nonce:uint256,deadline:uint256,policyDigest:bytes32'
};
export function buildSharedCustodyIntent(p){
 if(!p||Object.getPrototypeOf(p)!==Object.prototype||Object.keys(p).sort().join(',')!=='chain_id,type,value,wallet')throw Error('EXACT_SHARED_INTENT_REQUIRED');
 if(Object.values(Object.getOwnPropertyDescriptors(p)).some(d=>!Object.hasOwn(d,'value')))throw Error('SHARED_DATA_FIELDS_REQUIRED');
 if(!Object.hasOwn(shapes,p.type))throw Error('INVALID_SHARED_INTENT_TYPE');
 const uint=(v,bits)=>{if(typeof v!=='string'||!/^(0|[1-9][0-9]{0,77})$/.test(v)||BigInt(v)>=2n**BigInt(bits))throw Error('INVALID_SHARED_UINT');return v;};
 uint(p.chain_id,256);if(p.chain_id==='0')throw Error('INVALID_SHARED_CHAIN');
 const wallet=getAddress(p.wallet);if(/^0x0{40}$/i.test(wallet))throw Error('INVALID_SHARED_WALLET');
 const fields=shapes[p.type].split(',').map(f=>{const[name,type]=f.split(':');return {name,type};}),v=p.value;
 if(!v||Object.getPrototypeOf(v)!==Object.prototype||Object.keys(v).sort().join(',')!==fields.map(f=>f.name).sort().join(','))throw Error('EXACT_SHARED_FIELDS_REQUIRED');
 const value={};for(const f of fields){const d=Object.getOwnPropertyDescriptor(v,f.name);if(!Object.hasOwn(d,'value'))throw Error('SHARED_DATA_FIELDS_REQUIRED');
  value[f.name]=f.type==='address'?getAddress(d.value):f.type==='bytes32'?(typeof d.value==='string'&&/^0x[0-9a-f]{64}$/.test(d.value)?d.value:(()=>{throw Error('INVALID_SHARED_PUBLIC_DIGEST');})()):uint(d.value,Number(f.type.slice(4)));
 }
 if(value.epoch==='0'||value.deadline==='0'||p.type==='SharedRecovery'&&BigInt(value.target)>1n)throw Error('INVALID_SHARED_POLICY');
 const domain={name:'I-Mortal Shared Custody Wallet',version:'1',chainId:p.chain_id,verifyingContract:wallet},types={[p.type]:fields};
 return Object.freeze({domain,types,value,signingBytes:TypedDataEncoder.hash(domain,types,value),hardwareAlgorithm:'ECDSA-P256-SHA256-P1363',withdrawalThreshold:2,sharedCustodyActivated:false});
}
