// Synthetic RPC fixture only; no real addresses, signer or deployment.
import assert from 'node:assert/strict';import {Interface,keccak256} from 'ethers';
const a=n=>'0x'+n.toString(16).padStart(40,'0'),hash=n=>'0x'+n.repeat(64);
function fixture(){
 const binding={exchangeId:'pancakeswap',chainId:'8453',wallet:a(1),router:a(2),adapter:a(3),adapterCodeHash:keccak256('0x6003'),routerCodeHash:keccak256('0x6002'),sessionId:hash('a'),tokenIn:a(4),tokenOut:a(5)};
 const deployment={walletCodeHash:keccak256('0x6001'),gateway:a(6),gatewayCodeHash:keccak256('0x6006'),teeSigner:a(7),policyDigest:hash('b'),tokenInCodeHash:keccak256('0x6004'),tokenOutCodeHash:keccak256('0x6005')};
 const data=new Interface(['function swapExactTokensForTokens(uint256,uint256,address[],address,uint256)']).encodeFunctionData('swapExactTokensForTokens',[100,190,[a(4),a(5)],a(1),1100]);
 const state={chain:8453n,blockHash:hash('c'),timestamp:1000,reads:0,session:[a(6),a(3),binding.adapterCodeHash,a(4),a(5),100n,200n,0n,1200n,10n**18n,false],epoch:0n,sessionEpoch:0n,frozen:false,balance:1000n};
 const specs=[['executionGateway','address',()=>[a(6)]],['frozen','bool',()=>[state.frozen]],['sessionEpoch','uint256',()=>[state.epoch]],['sessionEpochOf','uint256',()=>[state.sessionEpoch]],['sessions','address,address,bytes32,address,address,uint128,uint128,uint128,uint64,uint256,bool',()=>state.session],['wallets','bool',()=>[true]],['teeSigner','address',()=>[deployment.teeSigner]],['policyDigest','bytes32',()=>[deployment.policyDigest]],['router','address',()=>[binding.router]],['routerCodeHash','bytes32',()=>[binding.routerCodeHash]],['balanceOf','uint256',()=>[state.balance]]];
 const functions=new Map(specs.map(([name,out,value])=>{const input=['sessions','sessionEpochOf'].includes(name)?'bytes32':['wallets','balanceOf'].includes(name)?'address':'';const abi=new Interface([`function ${name}(${input}) view returns(${out})`]);return[abi.getFunction(name).selector,{name,abi,value}];}));
 const provider={getNetwork:async()=>({chainId:state.chain}),getBlockNumber:async()=>100,getBlock:async()=>{state.reads++;return{hash:state.blockHash,timestamp:state.timestamp};},getCode:async(target,height)=>{assert.equal(height,100);return '0x600'+Number(BigInt(target));},call:async tx=>{assert.equal(tx.blockTag,100);const f=functions.get(tx.data.slice(0,10));return f.abi.encodeFunctionResult(f.name,f.value());}};
 return{args:{plan:{...binding,to:binding.router,value:'0',data,amountIn:'100',minimumOut:'190',deadline:1100},binding,deployment,provider,now:1000},state};
}
// Explicit plan fields prevent deployment/session fields entering public quotes.
function clean(f){for(const key of ['adapter','adapterCodeHash','router','routerCodeHash','sessionId'])delete f.args.plan[key];return f;}

export function sessionRpcFixture(){return clean(fixture());}
