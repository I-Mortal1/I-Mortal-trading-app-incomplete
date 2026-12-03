import test from 'node:test';
import assert from 'node:assert/strict';
import { Interface } from 'ethers';
import { EvmDexAdapter } from '../src/dex.mjs';
import {WalletGasAuthorization} from '../src/wallet-gas-authorization.mjs';
const wallet='0x'+'1'.repeat(40),router='0x'+'2'.repeat(40),tokenIn='0x'+'3'.repeat(40),tokenOut='0x'+'4'.repeat(40),factory='0x'+'5'.repeat(40);
const request={amountIn:'1000',slippageBps:50,deadline:Math.floor(Date.now()/1000)+120};
test('Uniswap refuses a direct quote before RPC when deployment binding is denied', async () => {
 let rpcCalls=0;
 const provider={async getNetwork(){rpcCalls++;},async call(){rpcCalls++;}};
 const driver={async verifyBinding(){return false;},async validateSwap(){assert.fail('must not validate a plan');}};
 const adapter=new EvmDexAdapter('uniswap',{wallet,router,tokenIn,tokenOut,chainId:8453,fee:3000},driver,provider);
 await assert.rejects(adapter.buildSwap(request),/EVM_DEVICE_WALLET_BINDING_REQUIRED/);
 assert.equal(rpcCalls,0);
});
const interfaces={
 uniswap:new Interface(['function quoteExactInput(bytes,uint256) returns(uint256,uint160[],uint32[],uint256)']),
 pancakeswap:new Interface(['function getAmountsOut(uint256,address[]) view returns(uint256[])']),
 aerodrome:new Interface(['function getAmountsOut(uint256,(address from,address to,bool stable,address factory)[]) view returns(uint256[])']),
 curve:new Interface(['function get_dy(int128,int128,uint256) view returns(uint256)'])
};
for(const id of Object.keys(interfaces))test(`${id} creates reviewed swap calldata with pinned recipient and minimum`,async()=>{
 const iface=interfaces[id];let submitted=0;
 const provider={async getNetwork(){return{chainId:8453n};},async call(tx){const parsed=iface.parseTransaction(tx);assert.ok(parsed);return iface.encodeFunctionResult(parsed.name,id==='uniswap'?[2000n,[],[],1n]:id==='curve'?[2000n]:[[1000n,2000n]]);},destroy(){}};
 const driver={async verifyBinding(){return true;},async validateSwap(plan){return plan.wallet===wallet&&plan.to===router&&plan.value==='0';},async prepareSwapBundle(plan){return {plan,approvals:[],syntheticOnly:true};},async validateSwapBundle(bundle){return bundle.syntheticOnly===true;},async submitSwapBundle(bundle){assert.equal(bundle.plan.wallet,wallet);submitted++;return{hash:'test'};}};
 driver.gasAuthorization=new WalletGasAuthorization({clock:Date.now,backend:{reserve:async({scopeDigest})=>({protocol:'imortal-wallet-gas-reserved-v1',scopeDigest,reservationRef:'a'.repeat(64),payerRef:'b'.repeat(64),expiresAt:Date.now()+60000,feeMarkupUnits:'0',maximumNetworkFeeUnits:'100000',networkFeeAsset:'native'}),assertReserved:async()=>true,bindSubmission:async()=>true}});
 driver.verifyWalletGasPlan=async(scope,reservation)=>scope.feeMarkupUnits==='0'&&reservation.payerRef==='b'.repeat(64);
 const adapter=new EvmDexAdapter(id,{wallet,router,tokenIn,tokenOut,chainId:8453,quoter:factory,fee:3000,factory,indexIn:0,indexOut:1},driver,provider);
 await adapter.probe();const plan=await adapter.buildSwap(request);
 assert.equal(plan.minimumOut,'1990');assert.equal(plan.amountIn,'1000');assert.ok(plan.data.startsWith('0x'));
 assert.equal(submitted,0);await adapter.submit(plan,{grant:'test-only'});assert.equal(submitted,1);
 await adapter.close();
});
test('reject wrong chains, excessive slippage and unapproved transaction plans',async()=>{
 const provider={async getNetwork(){return{chainId:1n};},destroy(){}};
 const driver={async verifyBinding(){return true;},async validateSwap(){return false;},async submitThroughWallet(){throw new Error('must not submit');}};
 const adapter=new EvmDexAdapter('pancakeswap',{wallet,router,tokenIn,tokenOut,chainId:8453},driver,provider);
 await assert.rejects(adapter.probe(),/BINDING/);
 await assert.rejects(adapter.buildSwap({...request,slippageBps:101}),/LIMITS/);
 await assert.rejects(adapter.submit({to:router},{grant:'test'}),/WALLET_NETWORK_FEE_AUTHORITY_REQUIRED/);
});
