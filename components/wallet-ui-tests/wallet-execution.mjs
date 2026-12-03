import test from 'node:test';
import assert from 'node:assert/strict';
import {resolve} from 'node:path';import {pathToFileURL} from 'node:url';
const root=pathToFileURL(resolve(process.argv[2]??'components/account-authentication-host/wwwroot')+'/');
const {walletIntent,createWalletExecution,verifiedReceiveAddress,uniswapEvmWalletNetworks}=await import(new URL('wallet-execution.mjs',root));
const recipient='0x'+'1'.repeat(40),token={symbol:'ETH',network:'eth',address:''};
const intent=()=>walletIntent({action:'send',network:'ethereum',token,amount:'1',recipient});
const review=()=>({requestId:'a',summary:'Send 1 ETH',submitted:false,requiresFreshBiometric:true,expiresAt:2000});
test('intent uses exact network, address and decimal amount; rejects network mismatch and missing contract',()=>{
 assert.equal(intent().asset,'native');assert.equal(intent().network,'Ethereum');
 for(const overrides of [{network:'base'},{amount:'1e2'},{recipient:'0x'+'0'.repeat(40)},{token:{...token,symbol:'USDC'}},{network:'bitcoin'}])assert.throws(()=>walletIntent({action:'send',network:'eth',token,amount:'1',recipient,...overrides}));
});
test('Base Uniswap swap prepares the selected chain and assets without submitting', async () => {
 const swap = {
  action: 'swap', network: 'base', exchangeId: 'uniswap', amount: '1',
  token: {symbol: 'ETH', network: 'base'},
  output: {symbol: 'USDC', network: 'base', address: '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913'},
 };
 const prepared = [];
 const flow = createWalletExecution({now: () => 1000, request: async (method, payload) => {
  assert.equal(method, 'chat-transaction-prepare');
  prepared.push(payload);
  return {...review(), summary: 'Base swap simulation review'};
 }});
 assert.throws(() => walletIntent({...swap, output: {...swap.output, network: 'eth'}}));
 const plan = walletIntent(swap);
 assert.equal(plan.network, 'Base');
 assert.equal(plan.asset, 'native');
 assert.equal(plan.outputAsset, swap.output.address);
 assert.equal(plan.exchangeId, 'uniswap');
 await flow.prepare(plan);
 assert.deepEqual(prepared, [{intent: plan}]);
});
test('verified receive address never reuses another network or unverified account',()=>{
 const wallet={deviceEnrollmentVerified:true,canTransact:true,network:'ethereum',address:recipient};
 assert.equal(verifiedReceiveAddress(wallet,'eth'),recipient);
 for(const candidate of [null,{...wallet,canTransact:false},{...wallet,deviceEnrollmentVerified:false},{...wallet,network:'base'},{...wallet,address:'0x'+'0'.repeat(40)}])assert.equal(verifiedReceiveAddress(candidate,'eth'),null);
});
test('Uniswap catalog EVM networks accept only same-network contract and receive intents',()=>{
 const networks=uniswapEvmWalletNetworks;
 for(const network of networks){
  const asset={symbol:'TOKEN',network,address:'0x'+'2'.repeat(40)},wallet={deviceEnrollmentVerified:true,canTransact:true,network,address:recipient};
  const send=walletIntent({action:'send',network,token:asset,amount:'1',recipient});
  assert.equal(typeof send.network,'string');assert.equal(send.asset,asset.address);assert.equal(verifiedReceiveAddress(wallet,network),recipient);
  assert.equal(verifiedReceiveAddress({...wallet,network:'base'},network),network==='base'?recipient:null);
 }
 for(const [directoryId,label] of [['xdai','Gnosis'],['sei-evm','Sei'],['zora-network','Zora']]){
  const asset={symbol:'TOKEN',network:directoryId,address:'0x'+'2'.repeat(40)},wallet={deviceEnrollmentVerified:true,canTransact:true,network:directoryId,address:recipient};
  assert.equal(walletIntent({action:'send',network:directoryId,token:asset,amount:'1',recipient}).network,label);
  assert.equal(verifiedReceiveAddress(wallet,directoryId),recipient);
 }
});
test('prepare never executes and approval is single-use',async()=>{
 const calls=[];const flow=createWalletExecution({now:()=>1000,request:async(method,payload)=>{calls.push([method,payload]);return method.endsWith('prepare')?review():{submitted:true,status:'pending',reference:'0xtx'};}});
 await flow.prepare(intent());assert.equal(calls.length,1);await flow.execute();assert.equal(calls[1][1].requestId,'a');await assert.rejects(()=>flow.execute(),/expired/);assert.equal(calls.length,2);
});
test('editing while preparation is in flight discards the late result',async()=>{
 let resolve;const flow=createWalletExecution({now:()=>1000,request:()=>new Promise(r=>resolve=r)});const pending=flow.prepare(intent());flow.invalidate();resolve(review());await assert.rejects(()=>pending,/changed/);await assert.rejects(()=>flow.execute(),/expired/);
});
test('expiry and missing native approval requirements cannot execute',async()=>{
 for(const result of [{...review(),expiresAt:999},{...review(),requiresFreshBiometric:false},{...review(),submitted:true}]){const flow=createWalletExecution({now:()=>1000,request:async()=>result});await assert.rejects(()=>flow.prepare(intent()),/valid native/);await assert.rejects(()=>flow.execute(),/expired/);}
});
test('transport failure after approval blocks retry and new write preparation',async()=>{
 let count=0;const flow=createWalletExecution({now:()=>1000,request:async()=>{if(count++===0)return review();throw Error('Transport timeout');}});await flow.prepare(intent());await assert.rejects(()=>flow.execute(),/timeout/);assert.equal(flow.uncertain,true);await assert.rejects(()=>flow.prepare(intent()),/Reconcile/);assert.equal(count,2);
});
test('concurrent requests and malformed submission receipts are blocked',async()=>{
 let resolve;const flow=createWalletExecution({now:()=>1000,request:()=>new Promise(r=>resolve=r)});const pending=flow.prepare(intent());await assert.rejects(()=>flow.prepare(intent()),/in progress/);resolve(review());await pending;
 const execution=flow.execute();await assert.rejects(()=>flow.execute(),/in progress/);resolve({submitted:false,status:'confirmed'});await assert.rejects(()=>execution,/uncertain/);assert.equal(flow.uncertain,true);
});

test('invalid or backwards clock never reaches native execution',async()=>{
 let time=1000,calls=0;const flow=createWalletExecution({now:()=>time,request:async()=>{calls++;return review();}});
 await flow.prepare(intent());time=999;await assert.rejects(()=>flow.execute(),/time is invalid/);assert.equal(calls,1);
 for(const bad of [NaN,Infinity]){time=bad;await assert.rejects(()=>flow.prepare(intent()),/time is invalid/);assert.equal(calls,1);}
});
test('unbounded reviews and control characters in receipts are rejected',async()=>{
 for(const result of [{...review(),expiresAt:122000},{...review(),summary:'x'.repeat(4001)},{...review(),requestId:''}]){
  const flow=createWalletExecution({now:()=>1000,request:async()=>result});await assert.rejects(()=>flow.prepare(intent()),/valid native/);
 }
 const flow=createWalletExecution({now:()=>1000,request:async method=>method.endsWith('prepare')?review():{submitted:true,status:'pending',reference:'secret\nnew log line'}});
 await flow.prepare(intent());await assert.rejects(()=>flow.execute(),/uncertain/);assert.equal(flow.uncertain,true);
});

test('sell intent does not require or attach a swap output token',()=>{
 const sell=walletIntent({action:'sell',network:'eth',token,amount:'1',exchangeId:'kraken'});
 assert.equal(sell.action,'sell');assert.equal(sell.asset,'native');assert.equal(sell.exchangeId,'kraken');
 assert.equal(Object.hasOwn(sell,'outputAsset'),false);
 assert.throws(()=>walletIntent({action:'sell',network:'base',token,amount:'1',exchangeId:'kraken'}));
 assert.throws(()=>walletIntent({action:'sell',network:'eth',token,amount:'1',exchangeId:''}));
 assert.throws(()=>walletIntent({action:'swap',network:'eth',token,amount:'1',exchangeId:'uniswap'}));
});
