// Public read-only checks. RPC state is not attestation, independent approval,
// a simulation, fee authorization, or permission to release a signing key.
import {Interface,getAddress,keccak256} from 'ethers';
import {encodeDexSessionSwap} from './dex-session.mjs';
import {reviewZkSyncRouter,reviewZkSyncV3Route,snapshotZkSyncRouteReview} from './eravm-code-review.mjs';
const walletAbi=new Interface([
 'function executionGateway() view returns(address)','function frozen() view returns(bool)',
 'function sessionEpoch() view returns(uint256)','function sessionEpochOf(bytes32) view returns(uint256)',
 'function sessions(bytes32) view returns(address agent,address adapter,bytes32 adapterCodeHash,address tokenIn,address tokenOut,uint128 perTrade,uint128 totalBudget,uint128 spent,uint64 validUntil,uint256 minimumRateX18,bool revoked)'
]);
const gatewayAbi=new Interface(['function wallets(address) view returns(bool)','function teeSigner() view returns(address)','function policyDigest() view returns(bytes32)']);
const adapterAbi=new Interface(['function router() view returns(address)','function routerCodeHash() view returns(bytes32)','function profile() view returns(uint8)','function permit2() view returns(address)','function permit2CodeHash() view returns(bytes32)','function factory() view returns(address)','function factoryCodeHash() view returns(bytes32)']);
const tokenAbi=new Interface(['function balanceOf(address) view returns(uint256)']);
const same=(a,b)=>typeof a==='string'&&typeof b==='string'&&a.toLowerCase()===b.toLowerCase();
const pin=v=>typeof v==='string'&&/^0x[\da-fA-F]{64}$/.test(v)&&!/^0x0{64}$/.test(v);
const address=v=>{const a=getAddress(v);if(/^0x0{40}$/i.test(a))throw Error('DEX_DEPLOYMENT_IDENTITY_REQUIRED');return a;};
function manifest(value,exchangeId){
 const names=['walletCodeHash','gateway','gatewayCodeHash','teeSigner','policyDigest','tokenInCodeHash','tokenOutCodeHash',...(exchangeId==='uniswap'?['permit2','permit2CodeHash']:exchangeId==='aerodrome'?['factoryCodeHash']:[])];
 if(!value||Object.getPrototypeOf(value)!==Object.prototype||Object.keys(value).sort().join(',')!==names.sort().join(','))throw Error('DEX_DEPLOYMENT_IDENTITY_REQUIRED');
 const copy={};for(const n of names){const d=Object.getOwnPropertyDescriptor(value,n);if(!d||!Object.hasOwn(d,'value'))throw Error('DEX_DEPLOYMENT_IDENTITY_REQUIRED');copy[n]=d.value;if(n.endsWith('Hash')||n==='policyDigest'){if(!pin(copy[n]))throw Error('DEX_DEPLOYMENT_IDENTITY_REQUIRED');}else copy[n]=address(copy[n]);}return copy;
}
export async function inspectDexSessionDeployment({plan,binding,deployment,provider,now}){
 // The caller must supply identities from an independently accepted deployment
 // record. Never learn/approve them from the RPC values being checked here.
 const call=encodeDexSessionSwap({plan,binding,now}),p=structuredClone(plan),b=structuredClone(binding),d=manifest(deployment,call.exchangeId);
 if(call.chainId==='324')throw Error('ERA_VM_DEPLOYMENT_VERIFIER_REQUIRED');
 const network=await provider.getNetwork();if(String(network.chainId)!==call.chainId)throw Error('DEX_DEPLOYMENT_CHAIN_MISMATCH');
 const head=await provider.getBlockNumber(),block=await provider.getBlock(head);
 if(!Number.isSafeInteger(head)||head<0||!pin(block?.hash)||!Number.isSafeInteger(block.timestamp)||block.timestamp>now+30||now-block.timestamp>120||p.deadline<=block.timestamp)throw Error('DEX_DEPLOYMENT_STALE_BLOCK');
 const read=async(target,abi,name,args=[])=>abi.decodeFunctionResult(name,await provider.call({to:target,data:abi.encodeFunctionData(name,args),blockTag:head}));
 const code=async(target,hash)=>{const bytes=await provider.getCode(target,head);if(bytes==='0x'||!same(keccak256(bytes),hash))throw Error('DEX_DEPLOYMENT_CODE_MISMATCH');};
 for(const[target,hash]of [[call.wallet,d.walletCodeHash],[call.router,call.routerCodeHash],[call.adapter,call.adapterCodeHash],[d.gateway,d.gatewayCodeHash],[b.tokenIn,d.tokenInCodeHash],[b.tokenOut,d.tokenOutCodeHash]])await code(target,hash);
 const s=await inspectWalletSessionState({call,p,b,d,read,code,now,blockTimestamp:block.timestamp});
 // Refuse a reorg during the pinned-height reads. All acceptance still needs
 // authenticated RPC plus independent proxy/factory dependency review.
 const after=await provider.getBlock(head);if(!same(after?.hash,block.hash)||String((await provider.getNetwork()).chainId)!==call.chainId)throw Error('DEX_DEPLOYMENT_REORG');
 return Object.freeze({protocol:'imortal-dex-session-deployment-inspection-v1',call,blockNumber:head,blockHash:block.hash,remainingBudgetUnits:(s.totalBudget-s.spent).toString(),sessionValidUntil:s.validUntil.toString(),deploymentRecordIndependentlyApproved:false,executionAuthorized:false,protectedSimulationRequired:true});
}

// Separate local review path. The production session preflight does not select it.
export async function inspectZkSyncSessionReview({plan,binding,deployment,route,provider,now}){
 const call=encodeDexSessionSwap({plan,binding,now});
 const p=structuredClone(plan),b=structuredClone(binding),r=snapshotZkSyncRouteReview(route);
 if(b?.chainId!=='324'||b.exchangeId!=='uniswap'||b.routerVersion!=='2.0'||!Number.isSafeInteger(now)){
  throw Error('ERA_VM_SESSION_REVIEW_BINDING_REQUIRED');
 }
 const d=manifest(deployment,call.exchangeId);
 if(!same(b.router,r?.contracts?.router?.address)||!same(b.routerCodeHash,r.contracts.router.hash)||
    !same(b.tokenIn,r.contracts.weth?.address)||!same(d.tokenInCodeHash,r.contracts.weth.hash)||
    !same(b.tokenOut,r.usdc?.proxy)||!same(d.tokenOutCodeHash,r.usdc.proxyHash)||
    !same(d.permit2,r.contracts.permit2?.address)||!same(d.permit2CodeHash,r.contracts.permit2.hash)||b.fee!==r.fee){
  throw Error('ERA_VM_SESSION_REVIEW_BINDING_MISMATCH');
 }
 const {blockNumber,blockHash}=r;
 const routeReview=await reviewZkSyncV3Route({provider,contracts:r.contracts,usdc:r.usdc,fee:r.fee,blockNumber,blockHash});
 const block=await provider.getBlock(blockNumber);
 if(block?.number!==blockNumber||!same(block.hash,blockHash)||!Number.isSafeInteger(block.timestamp)||
    block.timestamp>now+30||now-block.timestamp>120||p.deadline<=block.timestamp){
  throw Error('DEX_DEPLOYMENT_STALE_BLOCK');
 }
 const code=(router,expectedHash)=>reviewZkSyncRouter({provider,router,expectedHash,blockNumber,blockHash});
 for(const [target,hash] of [[call.wallet,d.walletCodeHash],[call.adapter,call.adapterCodeHash],[d.gateway,d.gatewayCodeHash]])await code(target,hash);
 const read=async(to,abi,method,args=[])=>abi.decodeFunctionResult(method,await provider.call({to,data:abi.encodeFunctionData(method,args),blockTag:blockNumber}));
 const s=await inspectWalletSessionState({call,p,b,d,read,code,now,blockTimestamp:block.timestamp});
 const after=await provider.getBlock(blockNumber);
 if(after?.number!==blockNumber||!same(after.hash,blockHash)||(await provider.getNetwork()).chainId!==324n)throw Error('DEX_DEPLOYMENT_REORG');
 return Object.freeze({protocol:'imortal-eravm-dex-session-review-v1',call,routeReview,blockNumber,blockHash,
  remainingBudgetUnits:(s.totalBudget-s.spent).toString(),sessionValidUntil:s.validUntil.toString(),
  deploymentRecordIndependentlyApproved:false,executionAuthorized:false,protectedSimulationRequired:true});
}

async function inspectWalletSessionState({call,p,b,d,read,code,now,blockTimestamp}){
 const gateway=(await read(call.wallet,walletAbi,'executionGateway'))[0];
 if(!same(gateway,d.gateway)||(await read(call.wallet,walletAbi,'frozen'))[0]||(await read(d.gateway,gatewayAbi,'wallets',[call.wallet]))[0]!==true||!same((await read(d.gateway,gatewayAbi,'teeSigner'))[0],d.teeSigner)||!same((await read(d.gateway,gatewayAbi,'policyDigest'))[0],d.policyDigest))throw Error('DEX_DEPLOYMENT_GATEWAY_MISMATCH');
 const s=await read(call.wallet,walletAbi,'sessions',[b.sessionId]);
 const epoch=(await read(call.wallet,walletAbi,'sessionEpoch'))[0],sessionEpoch=(await read(call.wallet,walletAbi,'sessionEpochOf',[b.sessionId]))[0];
 const input=BigInt(p.amountIn),minimum=BigInt(p.minimumOut);
 if(!same(s.agent,d.gateway)||!same(s.adapter,b.adapter)||!same(s.adapterCodeHash,b.adapterCodeHash)||!same(s.tokenIn,b.tokenIn)||!same(s.tokenOut,b.tokenOut)||s.revoked||epoch!==sessionEpoch||s.validUntil<=BigInt(Math.max(now,blockTimestamp))||BigInt(p.deadline)>=s.validUntil||s.perTrade<input||s.spent>s.totalBudget||s.totalBudget-s.spent<input||s.minimumRateX18===0n||minimum<(input*s.minimumRateX18+10n**18n-1n)/10n**18n)throw Error('DEX_DEPLOYMENT_SESSION_REJECTED');
 if(!same((await read(b.adapter,adapterAbi,'router'))[0],b.router)||!same((await read(b.adapter,adapterAbi,'routerCodeHash'))[0],b.routerCodeHash))throw Error('DEX_DEPLOYMENT_ADAPTER_MISMATCH');
 if(b.exchangeId!=='pancakeswap'){
  const expected=b.exchangeId==='uniswap'&&b.routerVersion==='2.1.2'?3n:{uniswap:0n,aerodrome:1n,curve:2n}[b.exchangeId];
  if((await read(b.adapter,adapterAbi,'profile'))[0]!==expected)throw Error('DEX_DEPLOYMENT_ADAPTER_MISMATCH');
  if(b.exchangeId==='uniswap'){
   await code(d.permit2,d.permit2CodeHash);
   if(!same((await read(b.adapter,adapterAbi,'permit2'))[0],d.permit2)||!same((await read(b.adapter,adapterAbi,'permit2CodeHash'))[0],d.permit2CodeHash))throw Error('DEX_DEPLOYMENT_ADAPTER_MISMATCH');
  }else if(b.exchangeId==='aerodrome'){
   await code(b.factory,d.factoryCodeHash);
   if(!same((await read(b.adapter,adapterAbi,'factory'))[0],b.factory)||!same((await read(b.adapter,adapterAbi,'factoryCodeHash'))[0],d.factoryCodeHash))throw Error('DEX_DEPLOYMENT_ADAPTER_MISMATCH');
  }
 }
 if((await read(b.tokenIn,tokenAbi,'balanceOf',[call.wallet]))[0]<input)throw Error('DEX_DEPLOYMENT_TOKEN_BALANCE');
 return s;
}
