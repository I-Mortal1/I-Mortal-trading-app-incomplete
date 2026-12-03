// SOFTWARE-ONLY EVM fixture. Mock registry/wallet/token are not production evidence.
import test from 'node:test';import assert from 'node:assert/strict';
import {Interface,Wallet,TypedDataEncoder,keccak256} from 'ethers';
import {createVM} from '@ethereumjs/vm';import {createCustomCommon,Mainnet,Hardfork} from '@ethereumjs/common';import {createBlock} from '@ethereumjs/block';
import {Account,createAddressFromString as addr,hexToBytes,bytesToHex} from '@ethereumjs/util';import {compile} from '../compile.mjs';
const mocks=`pragma solidity 0.8.37;
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
contract FeeTokenFixture is ERC20 {address public blocked;constructor() ERC20("Fixture USDC","USDC"){}function decimals()public pure override returns(uint8){return 6;}function mint(address a,uint n)external{_mint(a,n);}function blockRecipient(address a)external{blocked=a;}function _update(address from,address to,uint n)internal override{require(to!=blocked);super._update(from,to,n);}}
contract FeeRegistryFixture{mapping(address=>bool)public wallets;function register(address a)external{wallets[a]=true;}}
contract FeeWalletFixture{bool public frozen;function freeze(bool v)external{frozen=v;}function invoke(address to,bytes calldata data)external returns(bytes memory){(bool ok,bytes memory result)=to.call(data);require(ok);return result;}}`;
const contracts=compile({'FeeFixtures.sol':{content:mocks}}).contracts;
const art=n=>Object.values(contracts).find(x=>x[n])?.[n],USDC='0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const types={CompletedTradeFee:'wallet:address,authorizationVersion:uint256,venueRef:bytes32,sourceAccountRef:bytes32,orderRef:bytes32,receiptDigest:bytes32,agentGrantRef:bytes32,agentExecutionDigest:bytes32,gasReimbursement:uint256,providerCost:uint256,completedAt:uint64,validAfter:uint64,deadline:uint64'.split(',').map(x=>{const[name,type]=x.split(':');return{name,type};})};
async function fixture(chainId=8453){
 const common=createCustomCommon({chainId},Mainnet,{hardfork:Hardfork.Cancun}),vm=await createVM({common}),signer=Wallet.createRandom();
 const caller=addr('0x'+'1'.repeat(40)),relayer=addr('0x'+'2'.repeat(40)),treasury=addr('0x'+'3'.repeat(40)),other=addr('0x'+'4'.repeat(40));let now=1000n;
 for(const a of [caller,relayer,other])await vm.stateManager.putAccount(a,new Account(0n,10n**24n));
 await vm.stateManager.putCode(addr(USDC),hexToBytes('0x'+art('FeeTokenFixture').evm.deployedBytecode.object));
 async function raw(to,data,who=caller){return vm.evm.runCall({caller:who,to,data:hexToBytes(data),gasLimit:50000000n,block:createBlock({header:{number:1n,timestamp:now,gasLimit:100000000n,baseFeePerGas:0n}},{common})});}
 async function deploy(name,args=[],ok=true){const a=art(name),i=new Interface(a.abi),r=await raw(undefined,'0x'+a.evm.bytecode.object+i.encodeDeploy(args).slice(2));if(ok)assert.equal(r.execResult.exceptionError,undefined,bytesToHex(r.execResult.returnValue));else assert(r.execResult.exceptionError);return r.createdAddress;}
 async function call(to,name,method,args=[],who=caller,ok=true){const i=new Interface(art(name).abi),r=await raw(to,i.encodeFunctionData(method,args),who);if(ok)assert.equal(r.execResult.exceptionError,undefined,method+': '+bytesToHex(r.execResult.returnValue));else assert(r.execResult.exceptionError,'Expected rejection: '+method);return r.execResult.exceptionError?null:i.decodeFunctionResult(method,bytesToHex(r.execResult.returnValue));}
 const registry=await deploy('FeeRegistryFixture'),wallet=await deploy('FeeWalletFixture');
 const constructorArgs=[registry.toString(),signer.address,treasury.toString(),relayer.toString()];
 if(chainId!==8453){await deploy('CompletedTradeFeeCollector',constructorArgs,false);return;}
 const collector=await deploy('CompletedTradeFeeCollector',constructorArgs);
 await call(registry,'FeeRegistryFixture','register',[wallet.toString()]);await call(addr(USDC),'FeeTokenFixture','mint',[wallet.toString(),500000n]);
 const walletCall=(target,name,method,args=[],ok=true)=>call(wallet,'FeeWalletFixture','invoke',[target.toString(),new Interface(art(name).abi).encodeFunctionData(method,args)],caller,ok);
 const authorize=async(n=2,expiry=2000n)=>{await walletCall(collector,'CompletedTradeFeeCollector','authorize',[n,expiry]);await walletCall(addr(USDC),'FeeTokenFixture','approve',[collector.toString(),BigInt(n)*50000n]);};
 const base={wallet:wallet.toString(),authorizationVersion:1n,venueRef:'0x'+'a'.repeat(64),sourceAccountRef:'0x'+'b'.repeat(64),orderRef:'0x'+'c'.repeat(64),receiptDigest:'0x'+'d'.repeat(64),agentGrantRef:'0x'+'e'.repeat(64),agentExecutionDigest:'0x'+'f'.repeat(64),gasReimbursement:1000n,providerCost:100n,completedAt:1000n,validAfter:1000n,deadline:1100n};
 const sign=(q,domain={})=>signer.signTypedData({name:'I-Mortal Completed Trade Fee',version:'2',chainId,verifyingContract:collector.toString(),...domain},types,q);
 const collect=async(q=base,ok=true,who=relayer,s)=>call(collector,'CompletedTradeFeeCollector','collect',[q,s??await sign(q)],who,ok);
 const balance=a=>call(addr(USDC),'FeeTokenFixture','balanceOf',[a.toString()]).then(x=>x[0]);
 return {common,vm,caller,relayer,treasury,other,signer,registry,wallet,collector,base,deploy,call,walletCall,authorize,sign,collect,balance,setTime:v=>now=v};
}
test('native Base USDC fee totals exactly 50000 units including relayer costs',async()=>{const f=await fixture();await f.authorize();await f.collect();assert.equal(await f.balance(f.wallet),450000n);assert.equal(await f.balance(f.treasury),48900n);assert.equal(await f.balance(f.relayer),1100n);assert.equal((await f.call(f.collector,'CompletedTradeFeeCollector','authorizations',[f.wallet.toString()]))[2],1n);});
test('no consent, foreign caller, frozen wallet and wrong signer cannot collect',async()=>{const f=await fixture();await f.collect(f.base,false);await f.authorize();await f.collect(f.base,false,f.other);await f.collect(f.base,false,f.relayer,await Wallet.createRandom().signTypedData({name:'I-Mortal Completed Trade Fee',version:'2',chainId:8453,verifyingContract:f.collector.toString()},types,f.base));await f.call(f.wallet,'FeeWalletFixture','freeze',[true]);await f.collect(f.base,false);assert.equal(await f.balance(f.wallet),500000n);});
test('charge once persists across renewed authorization and quote changes',async()=>{const f=await fixture();await f.authorize();await f.collect();await f.collect(f.base,false);await f.authorize();await f.collect({...f.base,authorizationVersion:2n,receiptDigest:'0x'+'e'.repeat(64)},false);assert.equal(await f.balance(f.wallet),450000n);});
test('count limits, revoke and replaced grant version invalidate outstanding quotes',async()=>{const f=await fixture();await f.authorize(1);await f.collect();await f.collect({...f.base,orderRef:'0x'+'e'.repeat(64)},false);await f.authorize();await f.collect({...f.base,orderRef:'0x'+'e'.repeat(64)},false);await f.walletCall(f.collector,'CompletedTradeFeeCollector','revoke');await f.collect({...f.base,authorizationVersion:2n,orderRef:'0x'+'e'.repeat(64)},false);});
test('expired, future, retroactive and oversized-cost quotes are rejected',async()=>{const f=await fixture();await f.authorize();for(const patch of [{agentGrantRef:'0x'+'0'.repeat(64)},{agentExecutionDigest:'0x'+'0'.repeat(64)},{deadline:1000n},{validAfter:1001n},{completedAt:999n},{deadline:1121n},{gasReimbursement:50000n},{providerCost:49000n},{orderRef:'0x'+'0'.repeat(64)}])await f.collect({...f.base,...patch},false);f.setTime(2000n);await f.collect(f.base,false);assert.equal(await f.balance(f.wallet),500000n);});
test('both transfers and replay/count state roll back if USDC transfer fails',async()=>{const f=await fixture();await f.authorize();await f.call(addr(USDC),'FeeTokenFixture','blockRecipient',[f.relayer.toString()]);await f.collect(f.base,false);assert.equal(await f.balance(f.wallet),500000n);assert.equal(await f.balance(f.treasury),0n);assert.equal((await f.call(f.collector,'CompletedTradeFeeCollector','authorizations',[f.wallet.toString()]))[2],0n);await f.call(addr(USDC),'FeeTokenFixture','blockRecipient',[f.other.toString()]);await f.collect();assert.equal(await f.balance(f.wallet),450000n);});
test('firm quote binds exact fields, chain, and collector; zero cost sponsorship supported',async()=>{const f=await fixture();await f.authorize();const sig=await f.sign(f.base);await f.collect({...f.base,agentGrantRef:'0x'+'1'.repeat(64)},false,f.relayer,sig);await f.collect({...f.base,agentExecutionDigest:'0x'+'2'.repeat(64)},false,f.relayer,sig);await f.collect({...f.base,gasReimbursement:2000n},false,f.relayer,sig);await f.collect(f.base,false,f.relayer,await f.sign(f.base,{version:'1'}));await f.collect(f.base,false,f.relayer,await f.sign(f.base,{chainId:1}));await f.collect(f.base,false,f.relayer,await f.sign(f.base,{verifyingContract:f.registry.toString()}));await f.collect({...f.base,gasReimbursement:0n,providerCost:0n});assert.equal(await f.balance(f.treasury),50000n);});
test('EOA cannot self-authorize; deployment rejects other chains; code fits EIP170',async()=>{const f=await fixture();await f.call(f.collector,'CompletedTradeFeeCollector','authorize',[1,2000n],f.other,false);await fixture(1);assert(art('CompletedTradeFeeCollector').evm.deployedBytecode.object.length/2<24576);});

test('wallet migration cannot charge the same canonical completed order twice',async()=>{
 const f=await fixture();await f.authorize();await f.collect();
 const replacement=await f.deploy('FeeWalletFixture');
 await f.call(f.registry,'FeeRegistryFixture','register',[replacement.toString()]);
 await f.call(addr(USDC),'FeeTokenFixture','mint',[replacement.toString(),100000n]);
 for(const [target,name,method,args]of [[f.collector,'CompletedTradeFeeCollector','authorize',[1,2000n]],[addr(USDC),'FeeTokenFixture','approve',[f.collector.toString(),50000n]]])
  await f.call(replacement,'FeeWalletFixture','invoke',[target.toString(),new Interface(art(name).abi).encodeFunctionData(method,args)]);
 await f.collect({...f.base,wallet:replacement.toString()},false);
 assert.equal(await f.balance(replacement),100000n);
});
