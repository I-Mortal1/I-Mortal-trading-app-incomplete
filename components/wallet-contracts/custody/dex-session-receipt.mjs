// Read-only finalized execution evidence. Does not authorize signing or fees.
import {Interface,keccak256,verifyTypedData} from 'ethers';
import {encodeDexSessionSwap} from './dex-session.mjs';
import {buildPermitV2} from './permit-v2.mjs';
const gateway=new Interface(['function execute(address wallet,bytes data,uint256 deadline,bytes signature) returns(bytes)','event Executed(address indexed wallet,uint256 indexed nonce,bytes32 dataHash)']);
const same=(a,b)=>typeof a==='string'&&typeof b==='string'&&a.toLowerCase()===b.toLowerCase();
const pin=v=>typeof v==='string'&&/^0x[\da-fA-F]{64}$/.test(v)&&!/^0x0{64}$/.test(v);
export async function verifyDexSessionReceipt({plan,binding,deployment,reviewedAt,transactionHash,provider}){
 const p=structuredClone(plan),b=structuredClone(binding),d=structuredClone(deployment);
 const call=encodeDexSessionSwap({plan:p,binding:b,now:reviewedAt});
 if(!pin(transactionHash)||!pin(d.gatewayCodeHash)||!pin(d.walletCodeHash)||!pin(d.policyDigest))throw Error('DEX_RECEIPT_IDENTITIES_REQUIRED');
 if(String((await provider.getNetwork()).chainId)!==call.chainId)throw Error('DEX_RECEIPT_CHAIN_MISMATCH');
 const receipt=await provider.getTransactionReceipt(transactionHash),tx=await provider.getTransaction(transactionHash);
 if(receipt?.status!==1||!same(receipt.hash,transactionHash)||!same(tx?.hash,transactionHash)||!same(receipt.to,d.gateway)||!same(tx.to,d.gateway)||tx.value!==0n||String(tx.chainId)!==call.chainId||!Number.isSafeInteger(receipt.blockNumber)||receipt.blockNumber<0||!pin(receipt.blockHash)||!same(tx.blockHash,receipt.blockHash)||tx.blockNumber!==receipt.blockNumber)throw Error('DEX_RECEIPT_EXECUTION_REJECTED');
 const block=await provider.getBlock(receipt.blockNumber),finalized=await provider.getBlock('finalized');
 if(!same(block?.hash,receipt.blockHash)||!Number.isSafeInteger(block.timestamp)||block.timestamp<reviewedAt||block.timestamp>p.deadline||!Number.isSafeInteger(finalized?.number)||finalized.number<receipt.blockNumber||!pin(finalized.hash))throw Error('DEX_RECEIPT_FINALITY_REQUIRED');
 const outer=gateway.decodeFunctionData('execute',tx.data);
 if(gateway.encodeFunctionData('execute',outer).toLowerCase()!==tx.data.toLowerCase()||!same(outer[0],call.wallet)||!same(outer[1],call.data)||outer[2]<BigInt(block.timestamp)||outer[2]>BigInt(p.deadline))throw Error('DEX_RECEIPT_CALL_MISMATCH');
 const matching=receipt.logs.filter(log=>same(log.address,d.gateway)&&same(log.topics?.[0],gateway.getEvent('Executed').topicHash));
 if(matching.length!==1)throw Error('DEX_RECEIPT_EVENT_REQUIRED');
 const event=gateway.parseLog(matching[0]);
 if(!same(event.args.wallet,call.wallet)||!same(event.args.dataHash,keccak256(call.data)))throw Error('DEX_RECEIPT_EVENT_REQUIRED');
 const permit=buildPermitV2({chain_id:call.chainId,gateway:d.gateway,wallet:call.wallet,data:call.data,nonce:event.args.nonce.toString(),deadline:Number(outer[2]),policy_digest:d.policyDigest});
 if(!same(verifyTypedData(permit.domain,permit.types,permit.value,outer[3]),d.teeSigner))throw Error('DEX_RECEIPT_SIGNER_MISMATCH');
 // Historical code checks only compare supplied identities. Independent proxy
 // dependency, deployment/root approval and authenticated RPC are still needed.
 for(const[target,hash]of [[call.wallet,d.walletCodeHash],[d.gateway,d.gatewayCodeHash],[b.adapter,b.adapterCodeHash],[b.router,b.routerCodeHash],[b.tokenIn,d.tokenInCodeHash],[b.tokenOut,d.tokenOutCodeHash]]){
  if(!pin(hash))throw Error('DEX_RECEIPT_IDENTITIES_REQUIRED');
  const bytes=await provider.getCode(target,receipt.blockNumber);if(bytes==='0x'||!same(keccak256(bytes),hash))throw Error('DEX_RECEIPT_CODE_MISMATCH');
 }
 const again=await provider.getBlock(receipt.blockNumber);
 if(!same(again?.hash,receipt.blockHash)||String((await provider.getNetwork()).chainId)!==call.chainId)throw Error('DEX_RECEIPT_REORG');
 return Object.freeze({protocol:'imortal-finalized-dex-session-execution-v1',transactionHash,chainId:call.chainId,wallet:call.wallet,gateway:d.gateway,sessionId:b.sessionId,walletCallHash:keccak256(call.data),gatewayNonce:event.args.nonce.toString(),blockNumber:receipt.blockNumber,blockHash:receipt.blockHash,finalizedAtBlock:finalized.number,executionObserved:true,feeCollectionAuthorized:false,rootApprovalEstablished:false,gasPaymentVerified:false});
}
