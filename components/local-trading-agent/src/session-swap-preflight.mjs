// Public preparation only. Native simulation must cover the real gateway path,
// including its exact permit and gas charging; no impersonated wallet eth_call.
import {keccak256,toUtf8Bytes} from 'ethers';
import {inspectDexSessionDeployment} from '../../wallet-contracts/custody/dex-session-deployment.mjs';
import {readCanonicalSwapBalance,requireCurrentSwapBlock,snapshotWireRecord} from './I_Mortal-evm-history-wire.mjs';
import {pinGateway} from './pinned-gateway.mjs';
const same=(a,b)=>typeof a==='string'&&typeof b==='string'&&a.toLowerCase()===b.toLowerCase();
const fee=value=>{if(typeof value!=='string'||!/^(0|[1-9]\d{0,77})$/.test(value)||BigInt(value)>=2n**256n)throw Error('INVALID_SIMULATION_FEE');return BigInt(value);};
export async function inspectConfiguredSession({plan,configuration,provider,clock}){
 const c=configuration,b=c.sessionBinding,d=c.sessionDeployment;
 if(!b||!d||b.exchangeId!==c.exchangeId||b.chainId!==String(c.chainId)||!same(b.wallet,c.wallet)||!same(b.router,c.router)||!same(b.routerCodeHash,c.routerCodeHash)||!same(d.walletCodeHash,c.walletCodeHash)||!same(b.tokenIn,c.tokenIn)||!same(b.tokenOut,c.tokenOut))throw Error('SWAP_CONFIGURATION_MISMATCH');
 if(c.exchangeId==='uniswap'&&(b.fee!==c.fee||(b.routerVersion??'2.0')!==(c.routerVersion??'2.0')||!same(d.permit2,c.permit2)||!same(d.permit2CodeHash,c.permit2CodeHash))||c.exchangeId==='aerodrome'&&(b.stable!==c.stable||!same(b.factory,c.factory))||c.exchangeId==='curve'&&(b.indexIn!==c.indexIn||b.indexOut!==c.indexOut))throw Error('SWAP_CONFIGURATION_MISMATCH');
 return inspectDexSessionDeployment({plan,binding:b,deployment:d,provider,now:clock()});
}
export async function prepareSessionSwap({plan,configuration,provider,nativeWallet,clock}){
 const simulator=pinGateway(nativeWallet,['simulateDelegatedSessionSwap'],'NATIVE_ACCOUNT_SIMULATION_REQUIRED');
 const p=structuredClone(plan),c=structuredClone(configuration);
 const checked=await inspectConfiguredSession({plan:p,configuration:c,provider,clock});
 const sessionExecution=Object.freeze({call:checked.call,gateway:c.sessionDeployment.gateway,inspectionBlock:checked.blockNumber,inspectionBlockHash:checked.blockHash});
 const bundle={plan:p,approvals:[],sessionExecution};
 const bundleHash=keccak256(toUtf8Bytes(JSON.stringify(bundle)));
 const rpc=c.exchangeId==='uniswap'?pinGateway(provider,['send'],'STALE_SWAP_SIMULATION'):null;
 let simulation;
 try{
  const reply=await simulator.invoke('simulateDelegatedSessionSwap',structuredClone(bundle),bundleHash);
  simulation=snapshotWireRecord(reply,['success','bundleHash','executionTarget','walletCallHash','feePayer',
   'blockNumber','blockHash','gasLimit','maxFeePerGas','maxPriorityFeePerGas','additionalFeeWei']);
 }catch{throw Error('SWAP_SIMULATION_FAILED');}
 if(simulation.success!==true||simulation.bundleHash!==bundleHash||!same(simulation.executionTarget,sessionExecution.gateway)||!same(simulation.walletCallHash,keccak256(checked.call.data))||!same(simulation.feePayer,p.wallet))throw Error('SWAP_SIMULATION_FAILED');
 const {blockNumber:simulationBlock,blockHash:simulationBlockHash}=simulation;
 const gas=fee(simulation.gasLimit),max=fee(simulation.maxFeePerGas),priority=fee(simulation.maxPriorityFeePerGas),additional=fee(simulation.additionalFeeWei),total=gas*max+additional;
 if(simulationBlock!==checked.blockNumber||!same(simulationBlockHash,checked.blockHash))throw Error('STALE_SWAP_SIMULATION');
 if(rpc){
  await requireCurrentSwapBlock(rpc,String(p.chainId),simulationBlock,checked.blockHash);
 }else{
  const head=await provider.getBlockNumber(),block=await provider.getBlock(checked.blockNumber);
  if(!Number.isSafeInteger(head)||head<checked.blockNumber||head-checked.blockNumber>2||!same(block?.hash,checked.blockHash))throw Error('STALE_SWAP_SIMULATION');
 }
 if(p.deadline<=clock())throw Error('STALE_SWAP_SIMULATION');
 if(gas===0n||max===0n||priority>max||total>=2n**256n)throw Error('INVALID_SIMULATION_FEE');
 const balance=rpc?await readCanonicalSwapBalance(rpc,p.wallet,checked.blockHash):await provider.getBalance(p.wallet,checked.blockNumber);
 if(typeof balance!=='bigint'||balance<0n||balance>=2n**256n)throw Error('INVALID_NATIVE_FEE_BALANCE');
 if(balance<total)throw Error('INSUFFICIENT_NATIVE_FEE_BALANCE');
 if(rpc){
  await requireCurrentSwapBlock(rpc,String(p.chainId),simulationBlock,checked.blockHash);
 }else{
  if(String((await provider.getNetwork())?.chainId)!==String(p.chainId))throw Error('STALE_SWAP_SIMULATION');
  const finalHead=await provider.getBlockNumber();
  if(!Number.isSafeInteger(finalHead)||finalHead<checked.blockNumber||finalHead-checked.blockNumber>2)throw Error('STALE_SWAP_SIMULATION');
  if(!same((await provider.getBlock(checked.blockNumber))?.hash,checked.blockHash))throw Error('STALE_SWAP_SIMULATION');
 }
 if(p.deadline<=clock())throw Error('STALE_SWAP_SIMULATION');
 rpc?.current();
 return {...bundle,bundleHash,simulationBlock:checked.blockNumber,simulationBlockHash:checked.blockHash,maximumFeeWei:total.toString(),gasLimit:gas.toString(),maxFeePerGas:max.toString(),maxPriorityFeePerGas:priority.toString(),additionalFeeWei:additional.toString(),approvalRequired:false,readyForDeviceReview:true,submitted:false};
}
