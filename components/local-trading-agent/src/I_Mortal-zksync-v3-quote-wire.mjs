// Pending protected-host selection. This codec has no transport.
import {exactWireHex,snapshotWireRecord} from './I_Mortal-evm-history-wire.mjs';

const error='ZKSYNC_V3_QUOTE_WIRE_REQUIRED';
const deny=()=>{throw Error(error);};
const quoter='0x8cb537fc92e26d8ebbb760e632c95484b6ea3e28';
const quoteSingleSelector='0xc6a5026a';
const word=value=>value.toString(16).padStart(64,'0');
const zeroAddress='0x'+'0'.repeat(40);
const zeroHash='0x'+'0'.repeat(64);
const minDefaultSqrtPriceLimit=4295128740n;
const maxDefaultSqrtPriceLimit=1461446703485210103287273052203988822378723970341n;

export function encodeZksyncV3Quote(input){
 const {chainId,tokenIn,tokenOut,amountIn,fee,blockHash}=snapshotWireRecord(input,
  ['chainId','tokenIn','tokenOut','amountIn','fee','blockHash']);
 const source=exactWireHex(tokenIn,/^0x[0-9a-f]{40}$/i);
 const destination=exactWireHex(tokenOut,/^0x[0-9a-f]{40}$/i);
 const hash=exactWireHex(blockHash,/^0x[0-9a-f]{64}$/i);
 if(chainId!==324||source===zeroAddress||destination===zeroAddress||source===destination||hash===zeroHash||
    typeof amountIn!=='string'||/^[1-9][0-9]{0,76}$/.exec(amountIn)?.[0]!==amountIn||
    !Number.isInteger(fee)||fee<0||fee>=1000000||Object.is(fee,-0))deny();
 const amount=BigInt(amountIn);
 if(amount>=(1n<<255n))deny();
 const data=quoteSingleSelector+word(source.slice(2))+word(destination.slice(2))+word(amount)+word(fee)+word(0);
 return Object.freeze({chainId:324,method:'eth_call',params:Object.freeze([
  Object.freeze({to:quoter,data}),Object.freeze({blockHash:hash,requireCanonical:true}),
 ])});
}

export function decodeZksyncV3Quote(result){
 const raw=exactWireHex(result,/^0x[0-9a-f]{256}$/i).slice(2);
 const [amount,price,ticks,gas]=[0,64,128,192].map(offset=>BigInt('0x'+raw.slice(offset,offset+64)));
 // QuoterV2 uses the pool's default directional limit when the wire limit is zero.
 // At either limit the quote cannot distinguish exhausted input from a partial fill.
 // This check requires independently authenticated contract semantics and observations.
 if(amount===0n||amount>=(1n<<255n)||price<=minDefaultSqrtPriceLimit||price>=maxDefaultSqrtPriceLimit||
    ticks>=(1n<<32n)||gas===0n)deny();
 return Object.freeze({amountOut:amount.toString(),indicativeOnly:true,executionAuthorized:false});
}
