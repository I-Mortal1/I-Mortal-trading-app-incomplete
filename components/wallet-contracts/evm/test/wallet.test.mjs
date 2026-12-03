import test from 'node:test';import assert from 'node:assert/strict';import {generateKeyPairSync,sign} from 'node:crypto';
import {Interface,TypedDataEncoder,keccak256,AbiCoder,Wallet} from 'ethers';import {createVM} from '@ethereumjs/vm';import {Common,Mainnet,Hardfork} from '@ethereumjs/common';import {createBlock} from '@ethereumjs/block';import {Account,createAddressFromString as addr,hexToBytes,bytesToHex} from '@ethereumjs/util';import {compile} from '../compile.mjs';
const mocks=`pragma solidity 0.8.37; import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol"; import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
contract Token is ERC20 {constructor() ERC20("Test","T"){} function mint(address a,uint n)external{_mint(a,n);}}
contract Router {function swapExactTokensForTokens(uint n,uint m,address[] calldata p,address a,uint)external returns(uint[] memory r){IERC20(p[0]).transferFrom(msg.sender,address(this),n);require(n*2>=m);Token(p[p.length-1]).mint(a,n*2);r=new uint[](p.length);r[0]=n;r[p.length-1]=n*2;}}
contract BadAdapter {function swap(address a,address,uint n,uint,bytes calldata)external{IERC20(a).transferFrom(msg.sender,address(this),n);}}`;
const contracts=compile({'Mocks.sol':{content:mocks}}).contracts;
const art=name=>Object.values(contracts).find(x=>x[name])?.[name];
const caller=addr('0x'+'1'.repeat(40)),agent=addr('0x'+'2'.repeat(40)),other=addr('0x'+'3'.repeat(40));
const types={DeviceCall:'target:address,value:uint256,dataHash:bytes32,nonce:uint256,deadline:uint256',AgentSession:'id:bytes32,agent:address,adapter:address,adapterCodeHash:bytes32,tokenIn:address,tokenOut:address,perTrade:uint128,totalBudget:uint128,validUntil:uint64,minimumRateX18:uint256,nonce:uint256,deadline:uint256',RevokeSession:'id:bytes32,nonce:uint256,deadline:uint256',Freeze:'frozen:bool,nonce:uint256,deadline:uint256',RotateApproval:'x:bytes32,y:bytes32,nonce:uint256,deadline:uint256'};
function key(){const k=generateKeyPairSync('ec',{namedCurve:'prime256v1'}),j=k.publicKey.export({format:'jwk'});return {...k,x:'0x'+Buffer.from(j.x,'base64url').toString('hex'),y:'0x'+Buffer.from(j.y,'base64url').toString('hex')};}
function sig(name,value,key,wallet,chainId=1){const fields=types[name].split(',').map(f=>{const [name,type]=f.split(':');return{name,type};});const h=TypedDataEncoder.hash({name:'I-Mortal Device Wallet',version:'1',chainId,verifyingContract:wallet.toString()},{[name]:fields},value),raw=sign('sha256',Buffer.from(h.slice(2),'hex'),{key:key.privateKey,dsaEncoding:'ieee-p1363'}),N=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;let s=BigInt('0x'+raw.subarray(32).toString('hex'));if(s>N/2n)s=N-s;return '0x'+raw.subarray(0,32).toString('hex')+s.toString(16).padStart(64,'0');}
async function fixture(){
 const common=new Common({chain:Mainnet,hardfork:Hardfork.Cancun}),vm=await createVM({common}),owner=key(),approval=key();let now=1000n;
 for(const a of [caller,agent,other])await vm.stateManager.putAccount(a,new Account(0n,10n**24n));
 async function raw(to,data,who=caller){return vm.evm.runCall({caller:who,to,data:hexToBytes(data),gasLimit:50000000n,block:createBlock({header:{number:1n,timestamp:now,gasLimit:100000000n,baseFeePerGas:0n}},{common})});}
 async function deploy(name,args=[]){const a=art(name),iface=new Interface(a.abi),r=await raw(undefined,'0x'+a.evm.bytecode.object+iface.encodeDeploy(args).slice(2));assert.equal(r.execResult.exceptionError,undefined,bytesToHex(r.execResult.returnValue));return r.createdAddress;}
 async function call(to,contract,method,args=[],who=caller,ok=true){const iface=new Interface(art(contract).abi),r=await raw(to,iface.encodeFunctionData(method,args),who);if(ok)assert.equal(r.execResult.exceptionError,undefined,bytesToHex(r.execResult.returnValue));else assert.ok(r.execResult.exceptionError,'Expected revert');return r.execResult.exceptionError?null:iface.decodeFunctionResult(method,bytesToHex(r.execResult.returnValue));}
 const wallet=await deploy('DeviceWallet',[owner.x,owner.y,approval.x,approval.y]),input=await deploy('Token'),output=await deploy('Token'),router=await deploy('Router'),adapter=await deploy('V2SwapAdapter',[router.toString(),keccak256(await vm.stateManager.getCode(router))]);
 await call(input,'Token','mint',[wallet.toString(),1000n]);const id='0x'+'a'.repeat(64),p={agent:agent.toString(),adapter:adapter.toString(),adapterCodeHash:keccak256(await vm.stateManager.getCode(adapter)),tokenIn:input.toString(),tokenOut:output.toString(),perTrade:100n,totalBudget:200n,spent:0n,validUntil:2000n,minimumRateX18:10n**18n,revoked:false};
 const nonce=async()=> (await call(wallet,'DeviceWallet','deviceNonce'))[0];
 const grant=async()=>{const v={id,...p,nonce:await nonce(),deadline:1500n};await call(wallet,'DeviceWallet','grantSession',[id,p,1500n,sig('AgentSession',v,approval,wallet)]);};
 const route=()=>AbiCoder.defaultAbiCoder().encode(['address[]','uint256'],[[input.toString(),output.toString()],now+100n]);
 const swap=(amount=100n,min=amount,who=agent,ok=true)=>call(wallet,'DeviceWallet','executeAgentSwap',[id,amount,min,route()],who,ok);
 return {vm,owner,approval,wallet,input,output,adapter,router,id,p,nonce,grant,route,swap,call,deploy,setTime:t=>now=t};
}
test('Solidity wallet deploys with separate P256 ownership and approval keys',async()=>{const f=await fixture();assert.equal((await f.call(f.wallet,'DeviceWallet','ownerX'))[0],f.owner.x);assert.ok(art('DeviceWallet').evm.deployedBytecode.object.length/2<24576);});
test('device signatures bind calldata, exact value, chain and nonce; replay is rejected',async()=>{const f=await fixture(),data=new Interface(art('Token').abi).encodeFunctionData('transfer',[other.toString(),10n]),v={target:f.input.toString(),value:0n,dataHash:keccak256(data),nonce:0n,deadline:1500n},s=sig('DeviceCall',v,f.approval,f.wallet);
 await f.call(f.wallet,'DeviceWallet','executeDevice',[f.input.toString(),1n,data,1500n,s],caller,false);
 await f.call(f.wallet,'DeviceWallet','executeDevice',[f.input.toString(),0n,data,1500n,sig('DeviceCall',v,f.approval,f.wallet,2)],caller,false);
 await f.call(f.wallet,'DeviceWallet','executeDevice',[f.input.toString(),0n,data,1500n,s]);assert.equal((await f.call(f.input,'Token','balanceOf',[other.toString()]))[0],10n);
 await f.call(f.wallet,'DeviceWallet','executeDevice',[f.input.toString(),0n,data,1500n,s],caller,false);
});
test('agent swaps enforce caller, per-trade/total budget and floor; allowances reset to zero',async()=>{const f=await fixture();await f.grant();await f.swap(100n,100n,other,false);await f.swap(101n,101n,agent,false);await f.swap(100n,1n,agent,false);await f.swap();await f.swap();await f.swap(1n,1n,agent,false);assert.equal((await f.call(f.output,'Token','balanceOf',[f.wallet.toString()]))[0],400n);assert.equal((await f.call(f.input,'Token','allowance',[f.wallet.toString(),f.adapter.toString()]))[0],0n);assert.equal((await f.call(f.input,'Token','allowance',[f.adapter.toString(),f.router.toString()]))[0],0n);});
test('expiry, revocation and explicit owner freeze block agent execution',async()=>{for(const mode of ['expiry','revoke','freeze']){const f=await fixture();await f.grant();if(mode==='expiry')f.setTime(2000n);if(mode==='revoke'){const v={id:f.id,nonce:await f.nonce(),deadline:1500n};await f.call(f.wallet,'DeviceWallet','revokeSession',[f.id,1500n,sig('RevokeSession',v,f.approval,f.wallet)]);}if(mode==='freeze')await f.call(f.wallet,'DeviceWallet','setFrozen',[true,1500n,sig('Freeze',{frozen:true,nonce:0n,deadline:1500n},f.owner,f.wallet)]);await f.swap(100n,100n,agent,false);}});
test('adapter tampering or missing output rolls back balance, budget and approvals',async()=>{for(const mode of ['code','output']){const f=await fixture();if(mode==='output'){const bad=await f.deploy('BadAdapter');f.p.adapter=bad.toString();f.p.adapterCodeHash=keccak256(await f.vm.stateManager.getCode(bad));}await f.grant();if(mode==='code')await f.vm.stateManager.putCode(f.adapter,hexToBytes('0x00'));await f.swap(100n,100n,agent,false);assert.equal((await f.call(f.input,'Token','balanceOf',[f.wallet.toString()]))[0],1000n);assert.equal((await f.call(f.wallet,'DeviceWallet','sessions',[f.id])).spent,0n);}});
test('approval rotation requires owner freeze and invalidates every prior session',async()=>{const f=await fixture(),fresh=key();await f.grant();const v={x:fresh.x,y:fresh.y,nonce:0n,deadline:1500n};await f.call(f.wallet,'DeviceWallet','rotateApproval',[fresh.x,fresh.y,1500n,sig('RotateApproval',v,f.owner,f.wallet)],caller,false);await f.call(f.wallet,'DeviceWallet','setFrozen',[true,1500n,sig('Freeze',{frozen:true,nonce:0n,deadline:1500n},f.owner,f.wallet)]);await f.call(f.wallet,'DeviceWallet','rotateApproval',[fresh.x,fresh.y,1500n,sig('RotateApproval',{...v,nonce:1n},f.owner,f.wallet)]);await f.call(f.wallet,'DeviceWallet','setFrozen',[false,1500n,sig('Freeze',{frozen:false,nonce:2n,deadline:1500n},f.owner,f.wallet)]);await f.swap(100n,100n,agent,false);assert.equal((await f.call(f.wallet,'DeviceWallet','sessionEpoch'))[0],1n);});
test('factory CREATE2 prediction matches the actual wallet deployment',async()=>{const f=await fixture(),factory=await f.deploy('WalletFactory'),args=['0x'+'5'.repeat(64),f.owner.x,f.owner.y,f.approval.x,f.approval.y],pred=(await f.call(factory,'WalletFactory','predict',args))[0],actual=(await f.call(factory,'WalletFactory','create',args))[0];assert.equal(pred,actual);await f.call(factory,'WalletFactory','create',args,caller,false);});
test('malformed policies, bad keys and stale review signatures never grant authority',async()=>{const f=await fixture();for(const change of [{perTrade:0n},{totalBudget:1n},{tokenOut:f.input.toString()},{validUntil:1000n},{validUntil:20000000n},{adapterCodeHash:'0x'+'0'.repeat(64)},{spent:1n},{revoked:true}]){const p={...f.p,...change},v={id:f.id,...p,nonce:await f.nonce(),deadline:1500n};await f.call(f.wallet,'DeviceWallet','grantSession',[f.id,p,1500n,sig('AgentSession',v,f.approval,f.wallet)],caller,false);}const v={id:f.id,...f.p,nonce:0n,deadline:999n};await f.call(f.wallet,'DeviceWallet','grantSession',[f.id,f.p,999n,sig('AgentSession',v,f.approval,f.wallet)],caller,false);assert.equal(await f.nonce(),0n);});
test('constructor rejects invalid points and reuse of the registration key for trading approval',async()=>{const f=await fixture(),a=art('DeviceWallet'),iface=new Interface(a.abi);for(const args of [[f.owner.x,f.owner.y,f.owner.x,f.owner.y],['0x'+'0'.repeat(64),f.owner.y,f.approval.x,f.approval.y]]){const r=await f.vm.evm.runCall({caller,data:hexToBytes('0x'+a.evm.bytecode.object+iface.encodeDeploy(args).slice(2)),gasLimit:50000000n});assert.ok(r.execResult.exceptionError);}});

// Software keys are test fixtures only, never production TEE attestation.
const teeTypes={TeeExecution:[{name:'wallet',type:'address'},{name:'dataHash',type:'bytes32'},{name:'nonce',type:'uint256'},{name:'deadline',type:'uint256'},{name:'policyDigest',type:'bytes32'}]};
async function teeFixture(){
 const f=await fixture(),tee=Wallet.createRandom(),policy=keccak256('0x1234');
 const factory=await f.deploy('TeeWalletFactory',[caller.toString(),tee.address,policy]);
 const gateway=addr((await f.call(factory,'TeeWalletFactory','gateway'))[0]);
 const args=['0x'+'7'.repeat(64),f.owner.x,f.owner.y,f.approval.x,f.approval.y];
 const wallet=addr((await f.call(factory,'TeeWalletFactory','create',args))[0]);
 const permit=async(data,changes={})=>tee.signTypedData({name:'I-Mortal TEE Execution',version:'1',chainId:1,verifyingContract:gateway.toString(),...changes.domain},teeTypes,{wallet:wallet.toString(),dataHash:keccak256(data),nonce:(await f.call(gateway,'TeeExecutionGateway','nonce'))[0],deadline:1200n,policyDigest:policy,...changes.value});
 const relay=async(data,signature,ok=true,target=wallet)=>f.call(gateway,'TeeExecutionGateway','execute',[target.toString(),data,1200n,signature],other,ok);
 return {...f,factory,gateway,tee,policy,tw:wallet,permit,relay,args};
}
test('TEE factory restricts deployment and registry; release code fits EIP-170',async()=>{
 const f=await teeFixture();await f.call(f.factory,'TeeWalletFactory','create',[...f.args.slice(0,1).map(()=> '0x'+'8'.repeat(64)),...f.args.slice(1)],other,false);
 await f.call(f.gateway,'TeeExecutionGateway','register',[f.wallet.toString()],caller,false);
 assert.equal((await f.call(f.factory,'TeeWalletFactory','predict',f.args))[0].toLowerCase(),f.tw.toString());
 for(const name of ['TeeDeviceWallet','TeeWalletFactory','TeeExecutionGateway'])assert.ok(art(name).evm.deployedBytecode.object.length/2<=24576,name+' exceeds EIP-170');
});
test('every inherited mutation rejects direct calls, even with a valid owner signature',async()=>{
 const f=await teeFixture(),freeze=sig('Freeze',{frozen:true,nonce:0n,deadline:1500n},f.owner,f.tw);
 for(const [method,args]of [['executeDevice',[f.input.toString(),0n,'0x',1500n,'0x']],['grantSession',[f.id,f.p,1500n,'0x']],['revokeSession',[f.id,1500n,'0x']],['executeAgentSwap',[f.id,1n,1n,'0x']],['setFrozen',[true,1500n,freeze]],['rotateApproval',[f.approval.x,f.approval.y,1500n,'0x']]])await f.call(f.tw,'TeeDeviceWallet',method,args,caller,false);
});
test('TEE permit binds wallet, full calldata, chain, policy, nonce and expiry; wallet signatures remain mandatory',async()=>{
 const f=await teeFixture(),iface=new Interface(art('TeeDeviceWallet').abi);
 const data=iface.encodeFunctionData('setFrozen',[true,1500n,sig('Freeze',{frozen:true,nonce:0n,deadline:1500n},f.owner,f.tw)]);
 for(const changes of [{domain:{chainId:2}},{domain:{verifyingContract:f.factory.toString()}},{value:{dataHash:keccak256('0x11')}},{value:{policyDigest:keccak256('0x99')}},{value:{nonce:1n}},{value:{wallet:f.wallet.toString()}}])await f.relay(data,await f.permit(data,changes),false);
 await f.relay(data,await Wallet.createRandom().signTypedData({name:'I-Mortal TEE Execution',version:'1',chainId:1,verifyingContract:f.gateway.toString()},teeTypes,{wallet:f.tw.toString(),dataHash:keccak256(data),nonce:0n,deadline:1200n,policyDigest:f.policy}),false);
 const good=await f.permit(data);await f.relay(iface.encodeFunctionData('setFrozen',[false,1500n,'0x']),good,false);
 await f.relay(data,good,false,f.wallet);
 const badOwner=iface.encodeFunctionData('setFrozen',[true,1500n,'0x']);await f.relay(badOwner,await f.permit(badOwner),false);
 assert.equal((await f.call(f.gateway,'TeeExecutionGateway','nonce'))[0],0n);
 await f.relay(data,good);assert.equal((await f.call(f.tw,'TeeDeviceWallet','frozen'))[0],true);
 await f.relay(data,good,false);
 const fresh=await f.permit(data);f.setTime(1201n);await f.relay(data,fresh,false);
});
test('TEE-approved agent swaps still enforce original budgets and allowances',async()=>{
 const f=await teeFixture(),iface=new Interface(art('TeeDeviceWallet').abi),p={...f.p,agent:f.gateway.toString()};
 await f.call(f.input,'Token','mint',[f.tw.toString(),1000n]);
 const grant=iface.encodeFunctionData('grantSession',[f.id,p,1500n,sig('AgentSession',{id:f.id,...p,nonce:0n,deadline:1500n},f.approval,f.tw)]);
 await f.relay(grant,await f.permit(grant));
 for(const n of [101n,100n,100n,1n]){const data=iface.encodeFunctionData('executeAgentSwap',[f.id,n,n,f.route()]);await f.relay(data,await f.permit(data),n===100n);}
 assert.equal((await f.call(f.input,'Token','allowance',[f.tw.toString(),f.adapter.toString()]))[0],0n);
 assert.equal((await f.call(f.output,'Token','balanceOf',[f.tw.toString()]))[0],400n);
});

async function teeV2Fixture(){
 const f=await fixture(),tee=Wallet.createRandom(),policy=keccak256('0x4567');
 const factory=await f.deploy('TeeWalletFactoryV2',[caller.toString(),tee.address,policy]);
 const gateway=addr((await f.call(factory,'TeeWalletFactoryV2','gateway'))[0]);
 const secondOwner=key(),secondApproval=key();
 const args1=['0x'+'4'.repeat(64),f.owner.x,f.owner.y,f.approval.x,f.approval.y];
 const args2=['0x'+'6'.repeat(64),secondOwner.x,secondOwner.y,secondApproval.x,secondApproval.y];
 const first=addr((await f.call(factory,'TeeWalletFactoryV2','create',args1))[0]);
 const second=addr((await f.call(factory,'TeeWalletFactoryV2','create',args2))[0]);
 const permit=async(wallet,data,{version='2',nonce=null}={})=>tee.signTypedData({name:'I-Mortal TEE Execution',version,chainId:1,verifyingContract:gateway.toString()},teeTypes,
  {wallet:wallet.toString(),dataHash:keccak256(data),nonce:nonce??(await f.call(gateway,'TeeExecutionGatewayV2','nonces',[wallet.toString()]))[0],deadline:1200n,policyDigest:policy});
 const relay=(wallet,data,signature,ok=true)=>f.call(gateway,'TeeExecutionGatewayV2','execute',[wallet.toString(),data,1200n,signature],other,ok);
 const freeze=(wallet,owner)=>new Interface(art('TeeDeviceWalletV2').abi).encodeFunctionData('setFrozen',[true,1500n,sig('Freeze',{frozen:true,nonce:0n,deadline:1500n},owner,wallet)]);
 return {...f,tee,policy,factory,gateway,first,second,secondOwner,args1,args2,permit,relay,freeze};
}
test('V2 gateway permits for different users remain valid in either submission order',async()=>{
 const f=await teeV2Fixture(),a=f.freeze(f.first,f.owner),b=f.freeze(f.second,f.secondOwner);
 const sa=await f.permit(f.first,a),sb=await f.permit(f.second,b);
 await f.relay(f.second,b,sb);
 assert.equal((await f.call(f.gateway,'TeeExecutionGatewayV2','nonces',[f.first.toString()]))[0],0n);
 await f.relay(f.first,a,sa);
 for(const w of [f.first,f.second])assert.equal((await f.call(f.gateway,'TeeExecutionGatewayV2','nonces',[w.toString()]))[0],1n);
 await f.relay(f.first,a,sa,false);await f.relay(f.second,b,sb,false);
});
test('V2 rejects V1 domain, cross-wallet permits and bypass of owner signatures',async()=>{
 const f=await teeV2Fixture(),a=f.freeze(f.first,f.owner);
 await f.relay(f.first,a,await f.permit(f.first,a,{version:'1'}),false);
 await f.relay(f.second,a,await f.permit(f.first,a),false);
 const bad=new Interface(art('TeeDeviceWalletV2').abi).encodeFunctionData('setFrozen',[true,1500n,'0x']);
 await f.relay(f.first,bad,await f.permit(f.first,bad),false);
 assert.equal((await f.call(f.gateway,'TeeExecutionGatewayV2','nonces',[f.first.toString()]))[0],0n);
 await f.relay(f.first,a,await f.permit(f.first,a));
 await f.call(f.second,'TeeDeviceWalletV2','setFrozen',[true,1500n,sig('Freeze',{frozen:true,nonce:0n,deadline:1500n},f.secondOwner,f.second)],caller,false);
});
test('V2 factory predicts unique deployed wallets and preserves deployment authorization',async()=>{
 const f=await teeV2Fixture();assert.notEqual(f.first.toString(),f.second.toString());
 for(const [args,wallet]of [[f.args1,f.first],[f.args2,f.second]]){
  assert.equal((await f.call(f.factory,'TeeWalletFactoryV2','predict',args))[0].toLowerCase(),wallet.toString());
  await f.call(f.factory,'TeeWalletFactoryV2','create',args,caller,false);
 }
 await f.call(f.factory,'TeeWalletFactoryV2','create',['0x'+'9'.repeat(64),...f.args1.slice(1)],other,false);
 for(const name of ['TeeWalletFactoryV2','TeeDeviceWalletV2','TeeExecutionGatewayV2'])assert.ok(art(name).evm.deployedBytecode.object.length/2<=24576);
});
