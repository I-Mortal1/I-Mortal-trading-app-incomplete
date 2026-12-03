import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {Interface,getAddress} from 'ethers';
import {pinGateway} from '../src/pinned-gateway.mjs';
import {encodeUniswapV3ExactInput} from '../src/uniswap-router-calldata.mjs';
import {encodeUniswapV3SingleHopQuote,decodeUniswapV3SingleHopQuote} from '../src/uniswap-v3-single-hop-quote.mjs';

const source=readFileSync(new URL('../src/dex.mjs',import.meta.url),'utf8');
const start=source.indexOf('const integer =');
const end=source.indexOf('export class SolanaDexAdapter');
assert.ok(start>=0&&end>start);
// Exercise the exact adapter section without loading the other exchange SDKs.
const makeAdapter=new Function('ScopedEvmDriver','requireAcceptedExchangeEgress','getAddress',
 'pinGateway','encodeUniswapV3ExactInput','encodeUniswapV3SingleHopQuote','decodeUniswapV3SingleHopQuote','Date',
 source.slice(start,end).replace('export class EvmDexAdapter','class EvmDexAdapter')+'\nreturn EvmDexAdapter;');

const abi=new Interface(['function quoteExactInput(bytes,uint256) returns(uint256,uint160[],uint32[],uint256)']);
const raw=abi.encodeFunctionResult('quoteExactInput',[200n,[2n**96n],[1n],1000n]);
const address=n=>'0x'+String(n).padStart(40,'0');
const config={routerVersion:'2.1.2',chainId:1,wallet:address(1),router:address(2),
 tokenIn:address(3),tokenOut:address(4),quoter:address(5),fee:3000};
const input={amountIn:'100',slippageBps:100,deadline:1700000120};

test('Uniswap confirms after plan validation and withholds stale or invalid plans',async()=>{
 for(const scenario of ['accepted','validation-denied','witness-expired','deadline-expired','provider-replaced']){
  const events=[];
  let now=1700000000000;
  const provider={send(method){assert.equal(method,'eth_call');events.push('quote');return raw;}};
  class FixtureDriver{
   async openUniswapQuoteBinding(){
    return {current:()=>true,atBlock:Object.freeze({blockHash:'0x'+'b'.repeat(64),requireCanonical:true}),
     async confirmBlock(){
      events.push('confirm');
      if(scenario==='deadline-expired')now=input.deadline*1000;
      if(scenario==='provider-replaced')provider.send=()=>assert.fail('replacement invoked');
      return scenario!=='witness-expired';
     }};
   }
   verifyBinding(){assert.fail('unexpected binding path');}
   async validateSwap(plan){
    events.push('validate');
    assert.ok(Object.isFrozen(plan));
    assert.equal(plan.minimumOut,'198');
    return scenario!=='validation-denied';
   }
  }
  const Adapter=makeAdapter(FixtureDriver,()=>events.push('egress-gate'),getAddress,pinGateway,
   encodeUniswapV3ExactInput,encodeUniswapV3SingleHopQuote,decodeUniswapV3SingleHopQuote,{now:()=>now});
  const driver=new FixtureDriver();
  driver.validateSwap=()=>assert.fail('replacement invoked');
  const pending=new Adapter('uniswap',config,driver,provider).buildSwap(input);
  if(scenario==='accepted')assert.equal((await pending).minimumOut,'198');
  else await assert.rejects(pending,{
   message:scenario==='validation-denied'?'SWAP_PLAN_NOT_AUTHORIZED':scenario==='deadline-expired'?
    'INVALID_SWAP_LIMITS':'EVM_DEVICE_WALLET_BINDING_REQUIRED',
  });
  assert.deepEqual(events,scenario==='validation-denied'?['egress-gate','quote','validate']:
   ['egress-gate','quote','validate','confirm']);
 }
});
