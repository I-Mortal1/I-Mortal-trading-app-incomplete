import test from 'node:test';import assert from 'node:assert/strict';import {keccak256} from 'ethers';
import {ScopedEvmDriver} from '../src/evm-driver.mjs';import {sessionRpcFixture} from './session-rpc-fixture.mjs';
import {prepareSessionSwap} from '../src/session-swap-preflight.mjs';

test('preflight keeps the original fee and block when the simulator reply changes during readback', async () => {
 let reply;
 let args;
 const f = fixture(({configuration, native, provider}) => {
  args = {configuration, nativeWallet: native, provider, clock: () => 1000};
  const simulate = native.simulateDelegatedSessionSwap;
  native.simulateDelegatedSessionSwap = async (...input) => (reply = await simulate(...input));
  const getBlockNumber = provider.getBlockNumber.bind(provider);
  provider.getBlockNumber = async () => {
   if (reply) {
    reply.blockNumber = 99;
    reply.gasLimit = '1';
   }
   return getBlockNumber();
  };
 });
 const result = await prepareSessionSwap({...args, plan: f.plan});
 assert.equal(result.simulationBlock, 100);
 assert.equal(result.maximumFeeWei, '210');
 assert.equal(f.submits(), 0);
});

test('preflight rejects a deadline reached during the balance lookup', async () => {
 let now = 1000;
 let args;
 const f = fixture(({configuration, native, provider}) => {
  args = {configuration, nativeWallet: native, provider, clock: () => now};
  provider.getBalance = async () => {
   now = 1100;
   return 1000n;
  };
 });
 await assert.rejects(prepareSessionSwap({...args, plan: f.plan}), /STALE_SWAP_SIMULATION/);
 assert.equal(f.submits(), 0);
});
test('preflight rejects malformed RPC balances before reporting readiness', async () => {
 for (const balance of [undefined, null, NaN, '1000', 1000, -1n, 2n ** 256n]) {
  let args;
  const f = fixture(({configuration, native, provider}) => {
   provider.getBalance = async () => balance;
   args = {configuration, nativeWallet: native, provider, clock: () => 1000};
  });
  await assert.rejects(prepareSessionSwap({...args, plan: f.plan}), {message: 'INVALID_NATIVE_FEE_BALANCE'});
  assert.equal(f.submits(), 0);
 }
});

function fixture(edit=()=>{}){
 const f=sessionRpcFixture(),{plan,binding,deployment,provider}=f.args;let submits=0;
 const originalCode=provider.getCode;provider.getCode=(target,height=100)=>originalCode(target,height);provider.getBalance=async()=>1000n;
 const configuration={...binding,walletCodeHash:deployment.walletCodeHash,sessionBinding:binding,sessionDeployment:deployment};
 const native={verifyDelegation:async()=>true,verifyWalletGasPlan:async()=>true,simulateSwapBundle:async()=>{throw Error('legacy simulation reached');},simulateDelegatedSessionSwap:async(b,bundleHash)=>({success:true,bundleHash,executionTarget:deployment.gateway,walletCallHash:keccak256(b.sessionExecution.call.data),feePayer:plan.wallet,blockNumber:100,blockHash:f.state.blockHash,gasLimit:'100',maxFeePerGas:'2',maxPriorityFeePerGas:'1',additionalFeeWei:'10'}),executePreparedDelegatedSwap:async b=>{assert.equal(b.approvals.length,0);assert.equal(b.sessionExecution.call.to,plan.wallet);submits++;return{hash:'synthetic'};}};
 const authorization={grant:{exchangeId:plan.exchangeId,chainId:plan.chainId,wallet:plan.wallet,tokenIn:plan.tokenIn,tokenOut:plan.tokenOut,maxInputUnits:'100',maxSlippageBps:50},intent:{amountIn:'100',deadline:1100,slippageBps:50}};
 edit({configuration,native,provider});const driver=new ScopedEvmDriver({configuration,provider,nativeWallet:native,clock:()=>1000});
 const reservation={protocol:'imortal-wallet-gas-reserved-v1',feeMarkupUnits:'0',maximumNetworkFeeUnits:'210'};
 const scope=b=>({venue:plan.exchangeId,network:plan.chainId,wallet:plan.wallet,payer:'user-wallet',feeMarkupUnits:'0',plan:b,authorization});
 return{...f,plan,native,driver,authorization,reservation,scope,submits:()=>submits};
}
test('session agent prepares and dispatches wallet calldata once without external approvals',async()=>{const f=fixture(),b=await f.driver.prepareSwapBundle(f.plan,f.authorization);assert.equal(b.maximumFeeWei,'210');assert.equal(b.approvalRequired,false);assert.equal(await f.driver.validateSwapBundle(b,f.authorization),true);await f.driver.submitSwapBundle(b,f.authorization,f.reservation,f.scope(b));await assert.rejects(f.driver.submitSwapBundle(b,f.authorization,f.reservation,f.scope(b)));assert.equal(f.submits(),1);});
test('configured session never falls back to raw router simulation',async()=>{const f=fixture(({native})=>delete native.simulateDelegatedSessionSwap);await assert.rejects(f.driver.prepareSwapBundle(f.plan,f.authorization),/SIMULATION_REQUIRED/);});
test('partial or mismatched session configuration fails closed',async()=>{for(const change of [c=>delete c.sessionBinding,c=>delete c.sessionDeployment,c=>c.sessionBinding.router=c.wallet]){const f=fixture(({configuration})=>change(configuration));await assert.rejects(f.driver.prepareSwapBundle(f.plan,f.authorization));assert.equal(f.submits(),0);}});
test('native simulation must bind gateway, wallet calldata and user wallet fee payer',async()=>{for(const change of [{executionTarget:'0x'+'9'.repeat(40)},{walletCallHash:'bad'},{feePayer:'0x'+'9'.repeat(40)},{blockNumber:99},{blockHash:'bad'}]){const f=fixture(({native})=>{const simulate=native.simulateDelegatedSessionSwap;native.simulateDelegatedSessionSwap=async(...args)=>({...await simulate(...args),...change});});await assert.rejects(f.driver.prepareSwapBundle(f.plan,f.authorization),/SIMULATION/);}});
test('revocation or exhausted budget after preparation blocks gas authorization and dispatch',async()=>{for(const[i,v]of [[10,true],[7,200n]]){const f=fixture(),b=await f.driver.prepareSwapBundle(f.plan,f.authorization);f.state.session[i]=v;assert.equal(await f.driver.verifyWalletGasPlan(f.scope(b),f.reservation),false);await assert.rejects(f.driver.submitSwapBundle(b,f.authorization,f.reservation,f.scope(b)));assert.equal(f.submits(),0);}});
test('changed wallet call, gateway, approvals or gas maximum cannot reuse preparation',async()=>{const f=fixture(),b=await f.driver.prepareSwapBundle(f.plan,f.authorization);for(const edit of [x=>x.sessionExecution.call.data+='00',x=>x.sessionExecution.gateway=f.plan.wallet,x=>x.approvals.push({to:f.plan.to}),x=>x.maximumFeeWei='1']){const changed=structuredClone(b);edit(changed);assert.equal(await f.driver.validateSwapBundle(changed,f.authorization),false);}});
test('gas reservation must cover full gateway execution fee',async()=>{const f=fixture(),b=await f.driver.prepareSwapBundle(f.plan,f.authorization);await assert.rejects(f.driver.submitSwapBundle(b,f.authorization,{...f.reservation,maximumNetworkFeeUnits:'209'},f.scope(b)));assert.equal(f.submits(),0);});
test('concurrent session dispatch consumes preparation atomically',async()=>{const f=fixture(),b=await f.driver.prepareSwapBundle(f.plan,f.authorization);const results=await Promise.allSettled([f.driver.submitSwapBundle(b,f.authorization,f.reservation,f.scope(b)),f.driver.submitSwapBundle(b,f.authorization,f.reservation,f.scope(b))]);assert.equal(results.filter(r=>r.status==='fulfilled').length,1);assert.equal(f.submits(),1);});
