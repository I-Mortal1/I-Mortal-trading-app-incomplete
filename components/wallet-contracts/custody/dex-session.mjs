// Public calldata only. No network, signer, private key, approval or authority.
// Trusted native execution must verify deployed wallet/adapter/router code and
// exact session, root/grant, simulation, gas budget and current TEE permit.
import {AbiCoder,Interface,getAddress,keccak256,solidityPacked} from 'ethers';
const abi=AbiCoder.defaultAbiCoder();
const walletAbi=new Interface(['function executeAgentSwap(bytes32 id,uint128 amountIn,uint256 minOut,bytes route)']);
const universal=new Interface(['function execute(bytes commands,bytes[] inputs,uint256 deadline) payable']);
const v2=new Interface(['function swapExactTokensForTokens(uint256,uint256,address[],address,uint256) returns(uint256[])']);
const aero=new Interface(['function swapExactTokensForTokens(uint256,uint256,(address from,address to,bool stable,address factory)[],address,uint256) returns(uint256[])']);
const curve=new Interface(['function exchange(int128,int128,uint256,uint256,address) returns(uint256)']);
const profiles={uniswap:['fee'],pancakeswap:[],aerodrome:['factory','stable'],curve:['indexIn','indexOut']};
const base=['exchangeId','chainId','wallet','router','adapter','adapterCodeHash','routerCodeHash','sessionId','tokenIn','tokenOut'];
function fields(value,names){
 if(!value||Object.getPrototypeOf(value)!==Object.prototype||Object.keys(value).sort().join(',')!==[...names].sort().join(','))throw Error('DEX_SESSION_FIELDS_REJECTED');
 const copy={};for(const name of names){const d=Object.getOwnPropertyDescriptor(value,name);if(!d||!Object.hasOwn(d,'value'))throw Error('DEX_SESSION_FIELDS_REJECTED');copy[name]=d.value;}return copy;
}
const address=x=>{const a=getAddress(x);if(/^0x0{40}$/i.test(a))throw Error('DEX_SESSION_ADDRESS_REJECTED');return a;};
const uint=x=>{if(typeof x!=='string'||!/^(0|[1-9]\d{0,77})$/.test(x)||BigInt(x)>=2n**256n)throw Error('DEX_SESSION_AMOUNT_REJECTED');return BigInt(x);};
const pin=x=>typeof x==='string'&&/^0x[\da-fA-F]{64}$/.test(x)&&!/^0x0{64}$/.test(x);
export function encodeDexSessionSwap(input){
 const args=fields(input,['plan','binding','now']);
 const p=fields(args.plan,['exchangeId','chainId','wallet','to','value','data','tokenIn','tokenOut','amountIn','minimumOut','deadline']);
 if(!Object.hasOwn(profiles,p.exchangeId))throw Error('DEX_SESSION_PROFILE_REJECTED');
 const hasRouterVersion=p.exchangeId==='uniswap'&&Object.hasOwn(args.binding??{},'routerVersion');
 const c=fields(args.binding,[...base,...profiles[p.exchangeId],...(hasRouterVersion?['routerVersion']:[])]);
 if(c.exchangeId!==p.exchangeId||c.chainId!==p.chainId||uint(p.chainId)===0n||p.value!=='0'||!pin(c.sessionId)||!pin(c.adapterCodeHash)||!pin(c.routerCodeHash))throw Error('DEX_SESSION_BINDING_REJECTED');
 const wallet=address(c.wallet),router=address(c.router),adapter=address(c.adapter),tokenIn=address(c.tokenIn),tokenOut=address(c.tokenOut);
 if(address(p.wallet)!==wallet||address(p.to)!==router||address(p.tokenIn)!==tokenIn||address(p.tokenOut)!==tokenOut||tokenIn===tokenOut||adapter===wallet||adapter===router)throw Error('DEX_SESSION_BINDING_REJECTED');
 const amount=uint(p.amountIn),minimum=uint(p.minimumOut);
 if(amount===0n||amount>=2n**128n||minimum===0n)throw Error('DEX_SESSION_AMOUNT_REJECTED');
 if(!Number.isSafeInteger(args.now)||args.now<0||!Number.isSafeInteger(p.deadline)||p.deadline<=args.now||p.deadline>args.now+300)throw Error('DEX_SESSION_DEADLINE_REJECTED');
 let route,expected;
 if(p.exchangeId==='uniswap'){
  if(![100,500,3000,10000].includes(c.fee)||(hasRouterVersion&&!['2.0','2.1.2'].includes(c.routerVersion)))throw Error('DEX_SESSION_PROFILE_REJECTED');
  route=abi.encode(['uint24','uint256'],[c.fee,p.deadline]);
  const types=['address','uint256','uint256','bytes','bool'];
  const values=[wallet,amount,minimum,solidityPacked(['address','uint24','address'],[tokenIn,c.fee,tokenOut]),true];
  if(c.routerVersion==='2.1.2'){
   const floor=minimum*10n**36n/amount;
   if(floor===0n||floor>=2n**256n)throw Error('DEX_SESSION_AMOUNT_REJECTED');
   types.push('uint256[]');
   values.push([floor]);
  }
  const payload=abi.encode(types,values);
  expected=universal.encodeFunctionData('execute',['0x00',[payload],p.deadline]);
 }else if(p.exchangeId==='pancakeswap'){
  route=abi.encode(['address[]','uint256'],[[tokenIn,tokenOut],p.deadline]);
  expected=v2.encodeFunctionData('swapExactTokensForTokens',[amount,minimum,[tokenIn,tokenOut],wallet,p.deadline]);
 }else if(p.exchangeId==='aerodrome'){
  if(typeof c.stable!=='boolean')throw Error('DEX_SESSION_PROFILE_REJECTED');
  route=abi.encode(['bool','uint256'],[c.stable,p.deadline]);
  expected=aero.encodeFunctionData('swapExactTokensForTokens',[amount,minimum,[[tokenIn,tokenOut,c.stable,address(c.factory)]],wallet,p.deadline]);
 }else{
  if(!Number.isInteger(c.indexIn)||!Number.isInteger(c.indexOut)||c.indexIn<0||c.indexIn>7||c.indexOut<0||c.indexOut>7||c.indexIn===c.indexOut)throw Error('DEX_SESSION_PROFILE_REJECTED');
  route=abi.encode(['int128','int128','uint256'],[c.indexIn,c.indexOut,p.deadline]);
  expected=curve.encodeFunctionData('exchange',[c.indexIn,c.indexOut,amount,minimum,wallet]);
 }
 if(typeof p.data!=='string'||p.data.toLowerCase()!==expected.toLowerCase())throw Error('DEX_SESSION_CALLDATA_REJECTED');
 const data=walletAbi.encodeFunctionData('executeAgentSwap',[c.sessionId,amount,minimum,route]);
 return Object.freeze({protocol:'imortal-dex-session-call-v1',exchangeId:p.exchangeId,chainId:p.chainId,wallet,adapter,adapterCodeHash:c.adapterCodeHash,router,routerCodeHash:c.routerCodeHash,sessionId:c.sessionId,route,quotedRouterCalldataDigest:keccak256(p.data),to:wallet,value:'0',data,executionAuthorized:false,deploymentVerificationRequired:true});
}
