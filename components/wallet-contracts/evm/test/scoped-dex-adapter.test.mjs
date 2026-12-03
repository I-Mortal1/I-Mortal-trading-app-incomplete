// Software-only EVM fixtures, never accepted router deployments or real trades.
import test from 'node:test';import assert from 'node:assert/strict';
import {Interface,AbiCoder,keccak256,TypedDataEncoder,Wallet} from 'ethers';import {createVM} from '@ethereumjs/vm';
import {generateKeyPairSync,sign} from 'node:crypto';
import {encodeDexSessionSwap} from '../../custody/dex-session.mjs';
import {inspectDexSessionDeployment} from '../../custody/dex-session-deployment.mjs';
import {verifyDexSessionReceipt} from '../../custody/dex-session-receipt.mjs';
import {createCustomCommon,Mainnet,Hardfork} from '@ethereumjs/common';import {createBlock} from '@ethereumjs/block';
import {Account,createAddressFromString as addr,hexToBytes,bytesToHex} from '@ethereumjs/util';import {compile} from '../compile.mjs';
const mocks=`pragma solidity 0.8.37;
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
contract DexToken is ERC20 {constructor() ERC20("Synthetic","SYN"){}function mint(address a,uint n) external {_mint(a,n);}}
contract DexFactory {}
contract DexPermit {struct P{uint160 amount;uint48 expiry;}mapping(address=>mapping(address=>mapping(address=>P)))public allowance;
function approve(address t,address s,uint160 a,uint48 e)external{allowance[msg.sender][t][s]=P(a,e);}
function transferFrom(address f,address to,uint160 n,address t)external{P storage p=allowance[f][t][msg.sender];require(p.amount>=n&&p.expiry>=block.timestamp);p.amount-=n;require(ERC20(t).transferFrom(f,to,n));}}
contract DexRouter {struct R{address from;address to;bool stable;address factory;}address public permit;bool public underpay;constructor(address p){permit=p;}function setUnderpay(bool b)external{underpay=b;}
bool public requireHopPrice;function setRequireHopPrice()external{requireHopPrice=true;}
function execute(bytes calldata commands,bytes[] calldata inputs,uint256 deadline)external payable{require(keccak256(commands)==keccak256(hex"00")&&inputs.length==1&&deadline>=block.timestamp);(address recipient,uint amount,uint minimum,bytes memory path,bool payer)=abi.decode(inputs[0],(address,uint,uint,bytes,bool));require(payer&&path.length==43);if(requireHopPrice){(,,,,,uint256[] memory floor)=abi.decode(inputs[0],(address,uint,uint,bytes,bool,uint256[]));require(floor.length==1&&floor[0]==minimum*1e36/amount);require(keccak256(inputs[0])==keccak256(abi.encode(recipient,amount,minimum,path,payer,floor)));}address a;address b;assembly{a:=shr(96,mload(add(path,32))) b:=shr(96,mload(add(path,55)))}DexPermit(permit).transferFrom(msg.sender,address(this),uint160(amount),a);DexToken(b).mint(recipient,underpay?1:amount*2);}
function swapExactTokensForTokens(uint n,uint,R[] calldata r,address to,uint deadline)external returns(uint[] memory result){require(r.length==1&&deadline>=block.timestamp&&r[0].factory.code.length>0);require(ERC20(r[0].from).transferFrom(msg.sender,address(this),n));DexToken(r[0].to).mint(to,underpay?1:n*2);result=new uint[](2);result[0]=n;result[1]=n*2;}}
contract DexCurve {address[2] public coins;constructor(address a,address b){coins=[a,b];}function exchange(int128 i,int128 j,uint n,uint,address to)external returns(uint){require(i==0&&j==1);require(ERC20(coins[0]).transferFrom(msg.sender,address(this),n));DexToken(coins[1]).mint(to,n*2);return n*2;}}`;
const compiled=compile({'ScopedDexFixtures.sol':{content:mocks}}),contracts=compiled.contracts;
const art=n=>Object.values(contracts).find(v=>v[n])?.[n],abi=AbiCoder.defaultAbiCoder(),zero='0x'+'0'.repeat(40),zeroHash='0x'+'0'.repeat(64);
async function fixture(profile=0){
 const common=createCustomCommon({chainId:8453},Mainnet,{hardfork:Hardfork.Cancun}),vm=await createVM({common}),caller=addr('0x'+'1'.repeat(40));await vm.stateManager.putAccount(caller,new Account(0n,10n**24n));
 const raw=(to,data)=>vm.evm.runCall({caller,to,data:hexToBytes(data),gasLimit:50000000n,block:createBlock({header:{number:1n,timestamp:1000n,gasLimit:100000000n,baseFeePerGas:0n}},{common})});
 async function deploy(name,args=[],ok=true){const a=art(name),r=await raw(undefined,'0x'+a.evm.bytecode.object+new Interface(a.abi).encodeDeploy(args).slice(2));if(ok)assert.equal(r.execResult.exceptionError,undefined,bytesToHex(r.execResult.returnValue));else assert(r.execResult.exceptionError);return r.createdAddress;}
 async function call(to,name,method,args=[],ok=true){const i=new Interface(art(name).abi),r=await raw(to,i.encodeFunctionData(method,args));if(ok)assert.equal(r.execResult.exceptionError,undefined,method+': '+bytesToHex(r.execResult.returnValue));else assert(r.execResult.exceptionError,'Expected rejection '+method);return r.execResult.exceptionError?null:i.decodeFunctionResult(method,bytesToHex(r.execResult.returnValue));}
 const input=await deploy('DexToken'),output=await deploy('DexToken'),permit=await deploy('DexPermit'),factory=await deploy('DexFactory'),router=profile===2?await deploy('DexCurve',[input.toString(),output.toString()]):await deploy('DexRouter',[permit.toString()]);
 const hash=async a=>keccak256(await vm.stateManager.getCode(a));
 const uniswap=profile===0||profile===3;
 const args=[profile,router.toString(),await hash(router),uniswap?permit.toString():zero,uniswap?await hash(permit):zeroHash,profile===1?factory.toString():zero,profile===1?await hash(factory):zeroHash];
 const adapter=await deploy('ScopedDexSwapAdapter',args);await call(input,'DexToken','mint',[caller.toString(),1000]);await call(input,'DexToken','approve',[adapter.toString(),1000]);
 const route=uniswap?abi.encode(['uint24','uint256'],[3000,1100]):profile===1?abi.encode(['bool','uint256'],[false,1100]):abi.encode(['int128','int128','uint256'],[0,1,1100]);
 const swap=(r=route,ok=true)=>call(adapter,'ScopedDexSwapAdapter','swap',[input.toString(),output.toString(),100,190,r],ok);
 const balance=a=>call(input,'DexToken','balanceOf',[a.toString()]).then(x=>x[0]);
 return {vm,caller,input,output,permit,factory,router,adapter,args,route,swap,call,deploy,balance,raw};
}
for(const [name,profile] of [['Uniswap V3',0],['Aerodrome',1],['Curve',2]])test(name+' compiled adapter returns output to caller and clears all approvals',async()=>{const f=await fixture(profile);await f.swap();assert.equal(await f.balance(f.caller),900n);assert.equal(await f.balance(f.adapter),0n);assert.equal((await f.call(f.output,'DexToken','balanceOf',[f.caller.toString()]))[0],200n);assert.equal((await f.call(f.input,'DexToken','allowance',[f.adapter.toString(),profile===0?f.permit.toString():f.router.toString()]))[0],0n);if(profile===0)assert.equal((await f.call(f.permit,'DexPermit','allowance',[f.adapter.toString(),f.input.toString(),f.router.toString()]))[0],0n);});
test('constructor rejects unpinned router, Permit2 and factory code',async()=>{for(const p of [0,1,2,3]){const f=await fixture(p);await f.deploy('ScopedDexSwapAdapter',[p,f.router.toString(),zeroHash,...f.args.slice(3)],false);if(p!==2){const args=[...f.args];args[p===1?6:4]=zeroHash;await f.deploy('ScopedDexSwapAdapter',args,false);}}});
test('Uniswap 2.1.2 emits the exact single-hop floor and clears Permit2 approvals',async()=>{
 const modern=await fixture(3);
 await modern.call(modern.router,'DexRouter','setRequireHopPrice');
 await modern.swap();
 assert.equal((await modern.call(modern.output,'DexToken','balanceOf',[modern.caller.toString()]))[0],200n);
 assert.equal((await modern.call(modern.input,'DexToken','allowance',[modern.adapter.toString(),modern.permit.toString()]))[0],0n);
 assert.equal((await modern.call(modern.permit,'DexPermit','allowance',[modern.adapter.toString(),modern.input.toString(),modern.router.toString()]))[0],0n);
 const legacy=await fixture(0);
 await legacy.call(legacy.router,'DexRouter','setRequireHopPrice');
 await legacy.swap(legacy.route,false);
 assert.equal(await legacy.balance(legacy.caller),1000n);
});
test('expired, overlong, unsupported fee and trailing route payloads revert',async()=>{const f=await fixture();for(const route of [abi.encode(['uint24','uint256'],[3000,999]),abi.encode(['uint24','uint256'],[3000,1301]),abi.encode(['uint24','uint256'],[2500,1100]),f.route+'00'])await f.swap(route,false);assert.equal(await f.balance(f.caller),1000n);});
test('Curve validates pool coin indexes against the requested tokens',async()=>{const f=await fixture(2);for(const pair of [[1,0],[0,0],[-1,1],[0,8]])await f.swap(abi.encode(['int128','int128','uint256'],[...pair,1100]),false);assert.equal(await f.balance(f.caller),1000n);});
test('insufficient actual output atomically rolls back token transfers and approvals',async()=>{for(const profile of [0,1]){const f=await fixture(profile);await f.call(f.router,'DexRouter','setUnderpay',[true]);await f.swap(f.route,false);assert.equal(await f.balance(f.caller),1000n);assert.equal(await f.balance(f.router),0n);assert.equal((await f.call(f.input,'DexToken','allowance',[f.adapter.toString(),profile===0?f.permit.toString():f.router.toString()]))[0],0n);}});
test('changed deployed router bytecode cannot receive token input',async()=>{const f=await fixture();await f.vm.stateManager.putCode(f.router,hexToBytes('0x00'));await f.swap(f.route,false);assert.equal(await f.balance(f.caller),1000n);});

// Ephemeral software keys below exist only in this isolated VM fixture. They
// provide no hardware attestation or production signer acceptance.
function softwareP256(){const pair=generateKeyPairSync('ec',{namedCurve:'prime256v1'}),j=pair.publicKey.export({format:'jwk'});return{...pair,x:'0x'+Buffer.from(j.x,'base64url').toString('hex'),y:'0x'+Buffer.from(j.y,'base64url').toString('hex')};}
const sessionFields='id:bytes32,agent:address,adapter:address,adapterCodeHash:bytes32,tokenIn:address,tokenOut:address,perTrade:uint128,totalBudget:uint128,validUntil:uint64,minimumRateX18:uint256,nonce:uint256,deadline:uint256'.split(',').map(s=>{const[name,type]=s.split(':');return{name,type};});
for(const [exchangeId,profile]of [['uniswap',0],['aerodrome',1],['curve',2]])test(exchangeId+' encoder executes through compiled V3 wallet and exact TEE gateway permit',async()=>{
 const f=await fixture(profile),owner=softwareP256(),approval=softwareP256(),tee=Wallet.createRandom(),policy=keccak256('0x1234');
 const factory=await f.deploy('TeeWalletFactoryV3',[f.caller.toString(),tee.address,policy,86400,86400]);
 const wallet=addr((await f.call(factory,'TeeWalletFactoryV3','create',['0x'+'d'.repeat(64),owner.x,owner.y,approval.x,approval.y]))[0]);
 const gateway=addr((await f.call(factory,'TeeWalletFactoryV3','gateway'))[0]);
 const walletInterface=new Interface(art('RecoverableDeviceWalletV3').abi);
 let lastGatewayData,lastGatewayLogs; const relay=async(data,ok=true)=>{const nonce=(await f.call(gateway,'TeeExecutionGatewayV2','nonces',[wallet.toString()]))[0];const signature=await tee.signTypedData({name:'I-Mortal TEE Execution',version:'2',chainId:8453,verifyingContract:gateway.toString()},{TeeExecution:[{name:'wallet',type:'address'},{name:'dataHash',type:'bytes32'},{name:'nonce',type:'uint256'},{name:'deadline',type:'uint256'},{name:'policyDigest',type:'bytes32'}]},{wallet:wallet.toString(),dataHash:keccak256(data),nonce,deadline:1100,policyDigest:policy});lastGatewayData=new Interface(art('TeeExecutionGatewayV2').abi).encodeFunctionData('execute',[wallet.toString(),data,1100,signature]);const result=await f.raw(gateway,lastGatewayData);if(ok){assert.equal(result.execResult.exceptionError,undefined);lastGatewayLogs=result.execResult.logs;}else assert(result.execResult.exceptionError);return result;};
 const id='0x'+'e'.repeat(64),p={agent:gateway.toString(),adapter:f.adapter.toString(),adapterCodeHash:keccak256(await f.vm.stateManager.getCode(f.adapter)),tokenIn:f.input.toString(),tokenOut:f.output.toString(),perTrade:100,totalBudget:100,spent:0,validUntil:1200,minimumRateX18:10n**18n,revoked:false};
 const digest=TypedDataEncoder.hash({name:'I-Mortal Recoverable Device Wallet',version:'3',chainId:8453,verifyingContract:wallet.toString()},{AgentSession:sessionFields},{id,...p,nonce:0,deadline:1100});
 const signature=sign('sha256',Buffer.from(digest.slice(2),'hex'),{key:approval.privateKey,dsaEncoding:'ieee-p1363'}),order=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;let s=BigInt('0x'+signature.subarray(32).toString('hex'));if(s>order/2n)s=order-s;
 await relay(walletInterface.encodeFunctionData('grantSession',[id,p,1100,'0x'+signature.subarray(0,32).toString('hex')+s.toString(16).padStart(64,'0')]));
 await f.call(f.input,'DexToken','mint',[wallet.toString(),100]);
 const binding={exchangeId,chainId:'8453',wallet:wallet.toString(),router:f.router.toString(),adapter:f.adapter.toString(),adapterCodeHash:p.adapterCodeHash,routerCodeHash:keccak256(await f.vm.stateManager.getCode(f.router)),sessionId:id,tokenIn:p.tokenIn,tokenOut:p.tokenOut};
 let data;
 if(profile===0){binding.fee=3000;data=new Interface(art('DexRouter').abi).encodeFunctionData('execute',['0x00',[abi.encode(['address','uint256','uint256','bytes','bool'],[wallet.toString(),100,190,'0x'+p.tokenIn.slice(2)+'000bb8'+p.tokenOut.slice(2),true])],1100]);}
 else if(profile===1){binding.factory=f.factory.toString();binding.stable=false;data=new Interface(art('DexRouter').abi).encodeFunctionData('swapExactTokensForTokens',[100,190,[[p.tokenIn,p.tokenOut,false,binding.factory]],wallet.toString(),1100]);}
 else{binding.indexIn=0;binding.indexOut=1;data=new Interface(art('DexCurve').abi).encodeFunctionData('exchange',[0,1,100,190,wallet.toString()]);}
 const encoded=encodeDexSessionSwap({binding,now:1000,plan:{exchangeId,chainId:'8453',wallet:wallet.toString(),to:f.router.toString(),value:'0',data,tokenIn:p.tokenIn,tokenOut:p.tokenOut,amountIn:'100',minimumOut:'190',deadline:1100}});
 assert.equal(encoded.data.slice(0,10),walletInterface.getFunction('executeAgentSwap').selector);
 assert.equal(walletInterface.decodeFunctionData('executeAgentSwap',encoded.data)[1],100n);
 const deployment={walletCodeHash:keccak256(await f.vm.stateManager.getCode(wallet)),gateway:gateway.toString(),gatewayCodeHash:keccak256(await f.vm.stateManager.getCode(gateway)),teeSigner:tee.address,policyDigest:policy,tokenInCodeHash:keccak256(await f.vm.stateManager.getCode(f.input)),tokenOutCodeHash:keccak256(await f.vm.stateManager.getCode(f.output)),...(profile===0?{permit2:f.permit.toString(),permit2CodeHash:keccak256(await f.vm.stateManager.getCode(f.permit))}:profile===1?{factoryCodeHash:keccak256(await f.vm.stateManager.getCode(f.factory))}:{})};
 const provider={getNetwork:async()=>({chainId:8453n}),getBlockNumber:async()=>1,getBlock:async()=>({hash:'0x'+'f'.repeat(64),timestamp:1000}),getCode:async(a,block)=>{assert.equal(block,1);return bytesToHex(await f.vm.stateManager.getCode(addr(a)));},call:async tx=>{assert.equal(tx.blockTag,1);const r=await f.raw(addr(tx.to),tx.data);assert.equal(r.execResult.exceptionError,undefined);return bytesToHex(r.execResult.returnValue);}};
 const inspection={plan:{exchangeId,chainId:'8453',wallet:wallet.toString(),to:f.router.toString(),value:'0',data,tokenIn:p.tokenIn,tokenOut:p.tokenOut,amountIn:'100',minimumOut:'190',deadline:1100},binding,deployment,provider,now:1000};
 const checked=await inspectDexSessionDeployment(inspection);assert.equal(checked.executionAuthorized,false);assert.equal(checked.remainingBudgetUnits,'100');assert.equal(checked.call.data,encoded.data);
 await assert.rejects(inspectDexSessionDeployment({...inspection,deployment:{...deployment,teeSigner:f.caller.toString()}}),/GATEWAY_MISMATCH/);
 await assert.rejects(inspectDexSessionDeployment({...inspection,deployment:{...deployment,walletCodeHash:'0x'+'1'.repeat(64)}}),/CODE_MISMATCH/);
 // Even correct session calldata cannot bypass the fixed gateway.
 assert((await f.raw(wallet,encoded.data)).execResult.exceptionError);
 await relay(encoded.data);
 const transactionHash='0x'+'9'.repeat(64),blockHash='0x'+'f'.repeat(64);
 const receiptProvider={...provider,getTransactionReceipt:async()=>({hash:transactionHash,status:1,to:gateway.toString(),blockNumber:1,blockHash,logs:lastGatewayLogs.map(([address,topics,data])=>({address:bytesToHex(address),topics:topics.map(bytesToHex),data:bytesToHex(data)}))}),getTransaction:async()=>({hash:transactionHash,to:gateway.toString(),value:0n,chainId:8453n,blockNumber:1,blockHash,data:lastGatewayData}),getBlock:async()=>({number:1,hash:blockHash,timestamp:1000})};
 const receiptEvidence=await verifyDexSessionReceipt({plan:inspection.plan,binding,deployment,reviewedAt:1000,transactionHash,provider:receiptProvider});
 assert.equal(receiptEvidence.executionObserved,true);assert.equal(receiptEvidence.gatewayNonce,'1');assert.equal(receiptEvidence.feeCollectionAuthorized,false);
 assert.equal((await f.call(f.output,'DexToken','balanceOf',[wallet.toString()]))[0],200n);
 assert.equal((await f.call(wallet,'RecoverableDeviceWalletV3','sessions',[id])).spent,100n);
 assert.equal((await f.call(f.input,'DexToken','allowance',[wallet.toString(),f.adapter.toString()]))[0],0n);
 // A fresh TEE permit cannot override the exhausted session budget.
 await relay(encoded.data,false);
 await assert.rejects(inspectDexSessionDeployment(inspection),/SESSION_REJECTED/);
 assert.equal((await f.call(gateway,'TeeExecutionGatewayV2','nonces',[wallet.toString()]))[0],2n);
});
