// Explicit V2 profile: nonces(wallet), EIP712 domain 2; no V1 fallback.
import {Interface,TypedDataEncoder,getAddress,keccak256,Signature,SigningKey} from 'ethers';
import {pathToFileURL} from 'node:url';
import {normalizePublicSigningKey} from './public-signing-key.mjs';
const types={TeeExecution:[{name:'wallet',type:'address'},{name:'dataHash',type:'bytes32'},{name:'nonce',type:'uint256'},{name:'deadline',type:'uint256'},{name:'policyDigest',type:'bytes32'}]};
const address=v=>{const a=getAddress(v);if(/^0x0{40}$/i.test(a))throw Error('INVALID_ADDRESS');return a;};
const uint=v=>{if(typeof v!=='string'||!/^(0|[1-9][0-9]{0,77})$/.test(v)||BigInt(v)>=2n**256n)throw Error('INVALID_UINT256');return v;};
export function buildPermitV2(p){
 if(!p||Object.keys(p).sort().join(',')!=='chain_id,data,deadline,gateway,nonce,policy_digest,wallet'||!/^0x[0-9a-f]{64}$/.test(p.policy_digest)||!/^0x(?:[0-9a-fA-F]{2}){4,65536}$/.test(p.data)||!Number.isSafeInteger(p.deadline)||p.deadline<=0)throw Error('INVALID_PERMIT');
 if(uint(p.chain_id)==='0')throw Error('INVALID_CHAIN');uint(p.nonce);
 const domain={name:'I-Mortal TEE Execution',version:'2',chainId:p.chain_id,verifyingContract:address(p.gateway)};
 const value={wallet:address(p.wallet),dataHash:keccak256(p.data),nonce:p.nonce,deadline:p.deadline,policyDigest:p.policy_digest};
 return {digest:TypedDataEncoder.hash(domain,types,value),domain,types,value};
}
export function encodeGatewayExecutionV2(p,rawSignature,publicKey){
 const expected=normalizePublicSigningKey(publicKey),{digest}=buildPermitV2(p);
 if(!/^0x[0-9a-f]{128}$/.test(rawSignature))throw Error('INVALID_HSM_SIGNATURE');
 let signature;
 for(const v of [27,28]){try{const s=Signature.from({r:rawSignature.slice(0,66),s:'0x'+rawSignature.slice(66),v});if(SigningKey.recoverPublicKey(digest,s)===expected)signature=s.serialized;}catch{}}
 if(!signature)throw Error('HSM_SIGNER_MISMATCH');
 const iface=new Interface(['function execute(address wallet,bytes data,uint256 deadline,bytes signature) returns(bytes)']);
 return {gateway:address(p.gateway),data:iface.encodeFunctionData('execute',[address(p.wallet),p.data,p.deadline,signature]),signature};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 let input='';for await(const chunk of process.stdin){input+=chunk;if(input.length>270000)throw Error('INPUT_TOO_LARGE');}
 const value=JSON.parse(input);
 if(value.operation==='digest')process.stdout.write(JSON.stringify(buildPermitV2(value.permit)));
 else if(value.operation==='encode')process.stdout.write(JSON.stringify(encodeGatewayExecutionV2(value.permit,value.signature,value.public_key)));
 else throw Error('UNSUPPORTED_OPERATION');
}
