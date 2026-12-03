import assert from 'node:assert/strict';
import {test} from 'node:test';
import {keccak256} from 'ethers';
import {encodeZksyncV3Quote,decodeZksyncV3Quote} from '../src/I_Mortal-zksync-v3-quote-wire.mjs';

const input={chainId:324,tokenIn:'0x'+'a'.repeat(40),tokenOut:'0x'+'b'.repeat(40),
 amountIn:'1250000',fee:3000,blockHash:'0x'+'c'.repeat(64)};
const word=value=>value.toString(16).padStart(64,'0');
const result=(amount=123n,price=1n<<96n,ticks=4n,gas=21000n)=>'0x'+[amount,price,ticks,gas].map(word).join('');

test('encodes the published single-pool exact-input ABI at a canonical ZKsync block',()=>{
 const call=encodeZksyncV3Quote(input);
 const abi='quoteExactInputSingle((address,address,uint256,uint24,uint160))';
 const selector=keccak256('0x'+Buffer.from(abi,'ascii').toString('hex')).slice(0,10);
 assert.deepEqual(call,{chainId:324,method:'eth_call',params:[
  {to:'0x8cb537fc92e26d8ebbb760e632c95484b6ea3e28',
   data:selector+word(input.tokenIn.slice(2))+word(input.tokenOut.slice(2))+word(1250000n)+word(3000)+word(0)},
  {blockHash:input.blockHash,requireCanonical:true},
 ]});
 assert.ok(Object.isFrozen(call)&&Object.isFrozen(call.params)&&call.params.every(Object.isFrozen));
});

test('rejects alternate chains, tokens, fee ranges and unsigned integer encodings',()=>{
 for(const change of [{chainId:'324'},{chainId:1},{tokenIn:'0x'+'0'.repeat(40)},{tokenOut:input.tokenIn.toUpperCase().replace('0X','0x')},
  {blockHash:'latest'},{blockHash:'0x'+'0'.repeat(64)},{fee:1000000},{fee:3000.5},{fee:-0},{amountIn:'01'},
  {amountIn:'1\n'},{amountIn:'0'},{amountIn:(1n<<255n).toString()},{amountIn:'2'.repeat(78)},{to:input.tokenIn}]){
  assert.throws(()=>encodeZksyncV3Quote({...input,...change}));
 }
 assert.doesNotThrow(()=>encodeZksyncV3Quote({...input,amountIn:((1n<<255n)-1n).toString()}));
});

test('rejects active request objects before invoking accessors or proxy hooks',()=>{
 let called=0;
 const accessor={...input};
 Object.defineProperty(accessor,'amountIn',{enumerable:true,get(){called++;return input.amountIn;}});
 const proxy=new Proxy(input,{ownKeys(){called++;return Reflect.ownKeys(input);}});
 assert.throws(()=>encodeZksyncV3Quote(accessor));
 assert.throws(()=>encodeZksyncV3Quote(proxy));
 assert.equal(called,0);
});

test('projects only a positive indicative output and denies execution authority',()=>{
 const quote=decodeZksyncV3Quote(result());
 assert.deepEqual(quote,{amountOut:'123',indicativeOnly:true,executionAuthorized:false});
 assert.ok(Object.isFrozen(quote));
});

test('rejects trailing or missing words, out-of-width returns and malformed results',()=>{
 for(const value of [result()+'00',result().slice(0,-64),result()+'\n',result(0n),result(1n<<255n),result(1n,0n),
  result(1n,1n<<160n),result(1n,1n<<96n,1n<<32n),result(1n,1n<<96n,0n,0n),{result:result()},'0x']){
  assert.throws(()=>decodeZksyncV3Quote(value));
 }
});

test('rejects possible partial fills at either default price limit',()=>{
 const lower=4295128739n+1n;
 const upper=1461446703485210103287273052203988822378723970342n-1n;
 for(const price of [lower-1n,lower,upper,upper+1n]){
  assert.throws(()=>decodeZksyncV3Quote(result(123n,price)),{message:'ZKSYNC_V3_QUOTE_WIRE_REQUIRED'});
 }
 for(const price of [lower+1n,upper-1n]){
  assert.deepEqual(decodeZksyncV3Quote(result(123n,price)),
   {amountOut:'123',indicativeOnly:true,executionAuthorized:false});
 }
});
