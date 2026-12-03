import {Contract,Interface,getAddress,keccak256,toUtf8Bytes} from 'ethers';
import {readCanonicalSwapBalance,requireCurrentSwapBlock,snapshotWireRecord} from './I_Mortal-evm-history-wire.mjs';
import {pinGateway} from './pinned-gateway.mjs';
const tokenAbi=['function balanceOf(address) view returns(uint256)','function allowance(address,address) view returns(uint256)','function approve(address,uint256) returns(bool)'];
const permitAbi=['function allowance(address,address,address) view returns(uint160,uint48,uint48)','function approve(address,address,uint160,uint48)'];
const amount=value=>{if(typeof value!=='string'||!/^(0|[1-9]\d{0,77})$/.test(value)||BigInt(value)>=2n**256n)throw Error('INVALID_SIMULATION_FEE');return BigInt(value);};
// Read-only preparation. Only the trusted native wallet may simulate the exact
// account execution bundle; an eth_call impersonating the router caller is insufficient.
export async function prepareEvmSwap({adapter,configuration,provider,nativeWallet,intent,clock=()=>Math.floor(Date.now()/1000)}){
 const simulator=pinGateway(nativeWallet,['simulateSwapBundle'],'NATIVE_ACCOUNT_SIMULATION_REQUIRED');
 const c=Object.freeze(structuredClone(configuration));
 await adapter.probe();
 const plan=await adapter.buildSwap(intent);
 if(String(plan.chainId)!==String(c.chainId)||getAddress(plan.wallet)!==getAddress(c.wallet)||getAddress(plan.to)!==getAddress(c.router)||getAddress(plan.tokenIn)!==getAddress(c.tokenIn)||getAddress(plan.tokenOut)!==getAddress(c.tokenOut)||plan.value!=='0'||plan.deadline<=clock())throw Error('SWAP_CONFIGURATION_MISMATCH');
 if(String((await provider.getNetwork()).chainId)!==plan.chainId)throw Error('CHAIN_MISMATCH');
 const token=new Contract(plan.tokenIn,tokenAbi,provider),input=BigInt(plan.amountIn),approvals=[];
 if(input<=0n||BigInt(plan.minimumOut)<=0n)throw Error('NO_EXECUTABLE_QUOTE');
 if(await token.balanceOf(plan.wallet)<input)throw Error('INSUFFICIENT_TOKEN_BALANCE');
 let spender=plan.to;
 if(plan.exchangeId==='uniswap'){
  if(!c.permit2||!/^0x[\da-fA-F]{64}$/.test(c.permit2CodeHash??''))throw Error('VERIFIED_PERMIT2_CONFIGURATION_REQUIRED');
  spender=getAddress(c.permit2);const code=await provider.getCode(spender);
  if(code==='0x'||keccak256(code).toLowerCase()!==c.permit2CodeHash.toLowerCase())throw Error('PERMIT2_CODE_MISMATCH');
  if(input>=(1n<<160n))throw Error('PERMIT2_AMOUNT_OVERFLOW');
 }
 const allowance=await token.allowance(plan.wallet,spender),erc20=new Interface(tokenAbi);
 // An existing nonzero allowance is reset explicitly before an exact-amount approval.
 if(allowance<input){
  if(allowance>0n)approvals.push({to:plan.tokenIn,value:'0',data:erc20.encodeFunctionData('approve',[spender,0n])});
  approvals.push({to:plan.tokenIn,value:'0',data:erc20.encodeFunctionData('approve',[spender,input])});
 }
 if(plan.exchangeId==='uniswap'){
  const permit=new Contract(spender,permitAbi,provider),[limit,expires]=await permit.allowance(plan.wallet,plan.tokenIn,plan.to);
  if(limit<input||expires<BigInt(plan.deadline))approvals.push({to:spender,value:'0',data:new Interface(permitAbi).encodeFunctionData('approve',[plan.tokenIn,plan.to,input,plan.deadline])});
 }
 const bundle=Object.freeze({plan,approvals:Object.freeze(approvals.map(item=>Object.freeze(item)))});
 const bundleHash=keccak256(toUtf8Bytes(JSON.stringify(bundle)));
 const rpc=plan.exchangeId==='uniswap'?pinGateway(provider,['send'],'STALE_SWAP_SIMULATION'):null;
 let simulation;
 try{
  const reply=await simulator.invoke('simulateSwapBundle',bundle,bundleHash);
  simulation=snapshotWireRecord(reply,['success','bundleHash','blockNumber','blockHash',
   'gasLimit','maxFeePerGas','maxPriorityFeePerGas','additionalFeeWei']);
 }catch{throw Error('SWAP_SIMULATION_FAILED');}
 if(simulation.success!==true||simulation.bundleHash!==bundleHash)throw Error('SWAP_SIMULATION_FAILED');
 const {blockNumber}=simulation;
 let blockHash;
 if(rpc){
  blockHash=await requireCurrentSwapBlock(rpc,plan.chainId,blockNumber,simulation.blockHash);
 }else{
  const head=await provider.getBlockNumber();
  if(!Number.isSafeInteger(head)||!Number.isSafeInteger(blockNumber)||blockNumber<0||blockNumber>head||head-blockNumber>2||plan.deadline<=clock())throw Error('STALE_SWAP_SIMULATION');
  blockHash=(await provider.getBlock(blockNumber))?.hash;
  if(typeof blockHash!=='string'||!blockHash||blockHash!==simulation.blockHash)throw Error('STALE_SWAP_SIMULATION');
 }
 if(rpc&&plan.deadline<=clock())throw Error('STALE_SWAP_SIMULATION');
 const gasLimit=amount(simulation.gasLimit),maxFeePerGas=amount(simulation.maxFeePerGas),priority=amount(simulation.maxPriorityFeePerGas),additional=amount(simulation.additionalFeeWei);
 if(gasLimit<=0n||maxFeePerGas<=0n||priority>maxFeePerGas)throw Error('INVALID_SIMULATION_FEE');
 const maximumFeeWei=gasLimit*maxFeePerGas+additional;
 if(maximumFeeWei>=2n**256n)throw Error('INVALID_SIMULATION_FEE');
 const balance=rpc?await readCanonicalSwapBalance(rpc,plan.wallet,blockHash):await provider.getBalance(plan.wallet,blockNumber);
 if(typeof balance!=='bigint'||balance<0n||balance>=2n**256n)throw Error('INVALID_NATIVE_FEE_BALANCE');
 if(balance<maximumFeeWei)throw Error('INSUFFICIENT_NATIVE_FEE_BALANCE');
 if(rpc){
  await requireCurrentSwapBlock(rpc,plan.chainId,blockNumber,blockHash);
 }else{
  if(String((await provider.getNetwork())?.chainId)!==plan.chainId)throw Error('STALE_SWAP_SIMULATION');
  const finalHead=await provider.getBlockNumber();
  if(!Number.isSafeInteger(finalHead)||finalHead<blockNumber||finalHead-blockNumber>2)throw Error('STALE_SWAP_SIMULATION');
  if((await provider.getBlock(blockNumber))?.hash!==blockHash)throw Error('STALE_SWAP_SIMULATION');
 }
 if(plan.deadline<=clock())throw Error('STALE_SWAP_SIMULATION');
 rpc?.current();
 return Object.freeze({...bundle,bundleHash,simulationBlock:simulation.blockNumber,simulationBlockHash:blockHash,maximumFeeWei:maximumFeeWei.toString(),gasLimit:gasLimit.toString(),maxFeePerGas:maxFeePerGas.toString(),maxPriorityFeePerGas:priority.toString(),additionalFeeWei:additional.toString(),approvalRequired:approvals.length>0,readyForDeviceReview:true,submitted:false});
}
