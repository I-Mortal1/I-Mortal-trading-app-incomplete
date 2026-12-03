import test from 'node:test';import assert from 'node:assert/strict';import {Interface,keccak256} from 'ethers';import {prepareEvmSwap} from '../src/swap-preflight.mjs';
import {encodeUniswapV3ExactInput} from '../src/uniswap-router-calldata.mjs';
import {inspectConfiguredSession,prepareSessionSwap} from '../src/session-swap-preflight.mjs';
import {sessionRpcFixture} from './session-rpc-fixture.mjs';
const wallet='0x'+'1'.repeat(40),router='0x'+'2'.repeat(40),tokenIn='0x'+'3'.repeat(40),tokenOut='0x'+'4'.repeat(40),permit2='0x'+'5'.repeat(40);
const blockHash='0x'+'b'.repeat(64);
const tokenAbi=new Interface(['function balanceOf(address) view returns(uint256)','function allowance(address,address) view returns(uint256)','function approve(address,uint256) returns(bool)']);
const permitAbi=new Interface(['function allowance(address,address,address) view returns(uint160,uint48,uint48)','function approve(address,address,uint160,uint48)']);
function fixture(overrides={}){
 const plan=Object.freeze({exchangeId:overrides.uniswap?'uniswap':'pancakeswap',chainId:'1',wallet,to:router,value:'0',tokenIn,tokenOut,amountIn:'100',minimumOut:'190',data:'0x1234',deadline:1100});
 const configuration={chainId:1,wallet,router,tokenIn,tokenOut,permit2,permit2CodeHash:keccak256('0x1234')};let submits=0;
 const provider={getNetwork:async()=>({chainId:overrides.chain??1n}),getCode:async()=>overrides.code??'0x1234',getBlockNumber:async()=>100,getBlock:async()=>({hash:blockHash}),getBalance:async()=>overrides.native??100000n,
  call:async tx=>{if(tx.to.toLowerCase()===permit2){const parsed=permitAbi.parseTransaction(tx);return permitAbi.encodeFunctionResult(parsed.name,[overrides.permitAllowance??0n,overrides.permitExpiry??0n,0n]);}
   const parsed=tokenAbi.parseTransaction(tx);return tokenAbi.encodeFunctionResult(parsed.name,[parsed.name==='balanceOf'?(overrides.balance??1000n):(overrides.allowance??0n)]);}};
 const adapter={probe:async()=>{},buildSwap:async()=>plan,submit:async()=>{submits++;}};
 provider.send=async(method,params)=>{
  if(method==='eth_chainId')return '0x'+(await provider.getNetwork()).chainId.toString(16);
  if(method==='eth_blockNumber')return '0x64';
  if(method==='eth_getBlockByNumber'){assert.deepEqual(params,['0x64',false]);return {number:'0x64',hash:blockHash};}
  assert.equal(method,'eth_getBalance');
  assert.deepEqual(params,[wallet,{blockHash,requireCanonical:true}]);
  return '0x'+(overrides.native??100000n).toString(16);
 };
 const nativeWallet={simulateSwapBundle:async(bundle,bundleHash)=>({success:overrides.success??true,bundleHash:overrides.wrongHash?'wrong':bundleHash,blockNumber:overrides.block??100,blockHash,gasLimit:'100',maxFeePerGas:'2',maxPriorityFeePerGas:'1',additionalFeeWei:'10'})};
 return {args:{adapter,configuration,provider,nativeWallet,intent:{amountIn:'100'},clock:()=>1000},getSubmits:()=>submits};
}
test('preflight checks balances, exact approval and native bundle fees without submission',async()=>{const f=fixture(),result=await prepareEvmSwap(f.args);assert.equal(result.maximumFeeWei,'210');assert.equal(result.readyForDeviceReview,true);assert.equal(result.submitted,false);assert.equal(f.getSubmits(),0);const decoded=tokenAbi.decodeFunctionData('approve',result.approvals[0].data);assert.equal(decoded[0].toLowerCase(),router);assert.equal(decoded[1],100n);});
test('nonzero insufficient allowances require explicit zero reset before exact approval',async()=>{const f=fixture({allowance:1n}),r=await prepareEvmSwap(f.args);assert.equal(r.approvals.length,2);assert.equal(tokenAbi.decodeFunctionData('approve',r.approvals[0].data)[1],0n);});
test('Uniswap approval uses verified Permit2 then finite router allowance',async()=>{const f=fixture({uniswap:true}),r=await prepareEvmSwap(f.args);assert.equal(r.approvals.length,2);assert.equal(tokenAbi.decodeFunctionData('approve',r.approvals[0].data)[0].toLowerCase(),permit2);const approval=permitAbi.decodeFunctionData('approve',r.approvals[1].data);assert.equal(approval[1].toLowerCase(),router);assert.equal(approval[2],100n);assert.equal(approval[3],1100n);});
test('adequate current allowances do not propose extra approvals',async()=>{const f=fixture({uniswap:true,allowance:100n,permitAllowance:100n,permitExpiry:1100n});assert.equal((await prepareEvmSwap(f.args)).approvals.length,0);});
test('rejects wrong chain, missing simulation, insufficient funds and changed Permit2 code',async()=>{for(const [options,error]of [[{chain:2n},/CHAIN/],[{balance:1n},/TOKEN_BALANCE/],[{native:1n},/FEE_BALANCE/],[{uniswap:true,code:'0x01'},/CODE_MISMATCH/]])await assert.rejects(()=>prepareEvmSwap(fixture(options).args),error);const f=fixture();f.args.nativeWallet={};await assert.rejects(()=>prepareEvmSwap(f.args),/SIMULATION_REQUIRED/);});
test('failed, mismatched and stale simulations cannot reach device review',async()=>{for(const options of [{success:false},{wrongHash:true},{block:97},{block:101}])await assert.rejects(()=>prepareEvmSwap(fixture(options).args),/SIMULATION/);});

test('manual preflight rejects invalid fee bounds and stale readbacks',async()=>{
 const invalidHead=fixture();
 invalidHead.args.provider.getBlockNumber=async()=>NaN;
 await assert.rejects(()=>prepareEvmSwap(invalidHead.args),/STALE_SWAP_SIMULATION/);

 for(const gasLimit of [2n**256n,2n**255n]){
  const f=fixture(),simulate=f.args.nativeWallet.simulateSwapBundle;
  f.args.nativeWallet.simulateSwapBundle=async(...args)=>({...await simulate(...args),gasLimit:String(gasLimit)});
  await assert.rejects(()=>prepareEvmSwap(f.args),/INVALID_SIMULATION_FEE/);
 }

 const expired=fixture();
 let now=1000;
 expired.args.clock=()=>now;
 expired.args.provider.getBalance=async()=>{now=1100;return 100000n;};
 await assert.rejects(()=>prepareEvmSwap(expired.args),/STALE_SWAP_SIMULATION/);
});

test('Uniswap session preflight rejects mismatched router versions before provider or clock access',async()=>{
 const codeHash=keccak256('0x1234');
 const binding={exchangeId:'uniswap',chainId:'8453',wallet,router,routerCodeHash:codeHash,tokenIn,tokenOut,fee:500};
 const deployment={walletCodeHash:codeHash,permit2,permit2CodeHash:codeHash};
 let effects=0;
 const unexpected=()=>{effects++;throw Error('Unexpected boundary access');};
 const provider=new Proxy({}, {get:unexpected});
 for(const [configured,presented] of [['2.1.2',undefined],['2.1.2','2.0'],['2.0','2.1.2']]){
  const configuration={...binding,...deployment,routerVersion:configured,
   sessionBinding:{...binding,...(presented===undefined?{}:{routerVersion:presented})},sessionDeployment:deployment};
  await assert.rejects(inspectConfiguredSession({configuration,provider,clock:unexpected}),/^Error: SWAP_CONFIGURATION_MISMATCH$/);
 }
 assert.equal(effects,0);
});

test('Base WETH to USDC binds the router 2.1.2 call and finite Permit2 approvals to the simulator',async()=>{
 const {args,getSubmits}=fixture({uniswap:true});
 const base={...args.configuration,chainId:8453,routerVersion:'2.1.2',fee:500,
  router:'0xd6145b2D3F379919E8CdEda7B97e37c4b2Ca9c40',
  tokenIn:'0x4200000000000000000000000000000000000006',
  tokenOut:'0x833589fcd6edb6e08f4c7c32d4f71b54bda02913'};
 const amount=10n**16n, minimum=17_200_000n, deadline=1100;
 const data=encodeUniswapV3ExactInput(base,amount,minimum,deadline);
 const plan={...await args.adapter.buildSwap(),chainId:'8453',to:base.router,tokenIn:base.tokenIn,
  tokenOut:base.tokenOut,amountIn:String(amount),minimumOut:String(minimum),deadline,data};
 args.provider.getNetwork=async()=>({chainId:8453n});
 const query=args.provider.call;
 args.provider.call=async tx=>{
  const method=tx.to.toLowerCase()===permit2?null:tokenAbi.parseTransaction(tx).name;
  if(method==='balanceOf')return tokenAbi.encodeFunctionResult(method,[amount]);
  return query(tx);
 };
 const simulate=args.nativeWallet.simulateSwapBundle;
 args.nativeWallet.simulateSwapBundle=async(bundle,hash)=>{
  assert.deepEqual(bundle.plan,plan);
  assert.equal(bundle.approvals.length,2);
  assert.equal(bundle.approvals[0].to,base.tokenIn);
  assert.equal(bundle.approvals[1].to,permit2);
  const approval=permitAbi.decodeFunctionData('approve',bundle.approvals[1].data);
  assert.equal(approval[1].toLowerCase(),base.router.toLowerCase());
  assert.equal(approval[2],amount);
  assert.equal(approval[3],BigInt(deadline));
  return simulate(bundle,hash);
 };
 const result=await prepareEvmSwap({...args,configuration:base,adapter:{...args.adapter,buildSwap:async()=>plan}});
 assert.equal(result.submitted,false);
 assert.equal(getSubmits(),0);
});

function delegatedUniswap(){
 const {args:{plan,binding,deployment,provider},state}=sessionRpcFixture();
 Object.assign(binding,{exchangeId:'uniswap',fee:500,routerVersion:'2.0'});
 Object.assign(deployment,{permit2:'0x'+'0'.repeat(39)+'8',permit2CodeHash:keccak256('0x6008')});
 plan.exchangeId='uniswap';
 plan.data=encodeUniswapV3ExactInput(binding,100n,190n,plan.deadline);
 const abi=new Interface(['function profile() view returns(uint8)','function permit2() view returns(address)',
  'function permit2CodeHash() view returns(bytes32)']);
 const call=provider.call;
 provider.call=async tx=>{
  const method=abi.getFunction(tx.data.slice(0,10));
  if(!method)return call(tx);
  return abi.encodeFunctionResult(method,[{profile:0n,permit2:deployment.permit2,permit2CodeHash:deployment.permit2CodeHash}[method.name]]);
 };
 return {provider,wallet:plan.wallet,hash:state.blockHash,chain:'0x2105',
  prepare:()=>prepareSessionSwap({plan,provider,clock:()=>1000,
   configuration:{...binding,...deployment,sessionBinding:binding,sessionDeployment:deployment},
   nativeWallet:{simulateDelegatedSessionSwap:async(bundle,bundleHash)=>({success:true,bundleHash,
    executionTarget:deployment.gateway,walletCallHash:keccak256(bundle.sessionExecution.call.data),feePayer:plan.wallet,
    blockNumber:100,blockHash:state.blockHash,gasLimit:'100',maxFeePerGas:'2',maxPriorityFeePerGas:'1',additionalFeeWei:'10'})}})};
}

for(const mode of ['manual','delegated']){
 test(`${mode} Uniswap review binds balance to the canonical hash and bypasses cached currentness`,async()=>{
  for(const change of ['none','chain','head','hash','height','malformedBalance','missingSend']){
   const manual=mode==='manual'?fixture({uniswap:true}):null;
   const run=manual?{provider:manual.args.provider,wallet,hash:blockHash,chain:'0x1',prepare:()=>prepareEvmSwap(manual.args)}:delegatedUniswap();
   let afterBalance=false;
   const reads=[];
   run.provider.getBalance=()=>assert.fail('Cached native balance used');
   run.provider.send=async(method,params)=>{
    reads.push(method);
    if(method==='eth_chainId')return afterBalance&&change==='chain'?'0x38':run.chain;
    if(method==='eth_blockNumber')return afterBalance&&change==='head'?'0x67':'0x64';
    if(method==='eth_getBlockByNumber'){
     assert.deepEqual(params,['0x64',false]);
     return {number:afterBalance&&change==='height'?'0x63':'0x64',hash:afterBalance&&change==='hash'?'0x'+'d'.repeat(64):run.hash};
    }
    assert.equal(method,'eth_getBalance');
    assert.deepEqual(params,[run.wallet,{blockHash:run.hash,requireCanonical:true}]);
    afterBalance=true;
    return change==='malformedBalance'?'0x0100':'0x400';
   };
   if(change==='missingSend')delete run.provider.send;
   if(change==='none'){
    const result=await run.prepare();
    assert.equal(result.maximumFeeWei,'210');
    assert.equal(result.simulationBlockHash,run.hash);
    assert.equal(result.submitted,false);
    assert.deepEqual(reads,['eth_chainId','eth_blockNumber','eth_getBlockByNumber','eth_getBalance','eth_chainId','eth_blockNumber','eth_getBlockByNumber']);
   }else{
    await assert.rejects(run.prepare(),{message:change==='malformedBalance'?'INVALID_NATIVE_FEE_BALANCE':'STALE_SWAP_SIMULATION'},change);
   }
  }
 });
}
