// Software P256/TEE fixtures only. No real hardware, deployment or funds.
import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {Interface,TypedDataEncoder,keccak256,Wallet} from 'ethers';
import {createVM} from '@ethereumjs/vm';
import {Common,Mainnet,Hardfork} from '@ethereumjs/common';
import {createBlock} from '@ethereumjs/block';
import {Account,createAddressFromString as addr,hexToBytes,bytesToHex} from '@ethereumjs/util';
import {compile} from '../compile.mjs';
import {recoveryIntentFixture} from '../../custody/recovery-intent-fixture.mjs';
const {buildRecoveryRequestV3,buildRecoveryFinalizeV3,buildRecoveryDeviceEnrollmentV3}=await recoveryIntentFixture(process.argv[2]);
const contracts=compile({'RecoveryMocks.sol':{content:`pragma solidity 0.8.37;
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
contract RecoveryToken is ERC20 { constructor() ERC20("Fixture","FIX"){} function mint(address a,uint n)external{_mint(a,n);}}
contract RecoveryAdapter {function swap(address a,address b,uint n,uint,bytes calldata)external {IERC20(a).transferFrom(msg.sender,address(this),n);RecoveryToken(b).mint(msg.sender,n);}}
`}}).contracts;
const art=name=>Object.values(contracts).find(x=>x[name])?.[name];
const caller=addr('0x'+'1'.repeat(40)),other=addr('0x'+'2'.repeat(40));
const shape={
 RotateApproval:'x:bytes32,y:bytes32,nonce:uint256,deadline:uint256',
 RecoveryDevice:'x:bytes32,y:bytes32,enabled:bool,epoch:uint256,nonce:uint256,deadline:uint256',
 RequestRecovery:'guardianX:bytes32,guardianY:bytes32,newOwnerX:bytes32,newOwnerY:bytes32,newApprovalX:bytes32,newApprovalY:bytes32,epoch:uint256,nonce:uint256,deadline:uint256,policyDigest:bytes32',
 FinalizeRecovery:'recoveryId:bytes32,nonce:uint256,deadline:uint256',
 CancelRecovery:'recoveryId:bytes32,nonce:uint256,deadline:uint256',
 Freeze:'frozen:bool,nonce:uint256,deadline:uint256',
 DeviceCall:'target:address,value:uint256,dataHash:bytes32,nonce:uint256,deadline:uint256',
 AgentSession:'id:bytes32,agent:address,adapter:address,adapterCodeHash:bytes32,tokenIn:address,tokenOut:address,perTrade:uint128,totalBudget:uint128,validUntil:uint64,minimumRateX18:uint256,nonce:uint256,deadline:uint256'
};
function key(){const k=generateKeyPairSync('ec',{namedCurve:'prime256v1'}),j=k.publicKey.export({format:'jwk'});return {...k,x:'0x'+Buffer.from(j.x,'base64url').toString('hex'),y:'0x'+Buffer.from(j.y,'base64url').toString('hex')};}
function signature(name,value,k,wallet,domain={}){
 const fields=shape[name].split(',').map(f=>{const[name,type]=f.split(':');return{name,type};});
 const h=TypedDataEncoder.hash({name:'I-Mortal Recoverable Device Wallet',version:'3',chainId:1,verifyingContract:wallet.toString(),...domain},{[name]:fields},value);
 let signingBytes=h;
 if(name==='RecoveryDevice'&&value.enabled===true){
  signingBytes=buildRecoveryDeviceEnrollmentV3({chain_id:String(domain.chainId??1),wallet:domain.verifyingContract??wallet.toString(),
   owner_nonce:String(value.nonce),deadline:String(value.deadline),owner_epoch:String(value.epoch),guardian_x:value.x,guardian_y:value.y}).signingBytes;
 }else if(name==='RequestRecovery'){
  signingBytes=buildRecoveryRequestV3({chain_id:String(domain.chainId??1),wallet:domain.verifyingContract??wallet.toString(),
   recovery_nonce:String(value.nonce),deadline:String(value.deadline),owner_epoch:String(value.epoch),policy_digest:value.policyDigest,
   guardian_x:value.guardianX,guardian_y:value.guardianY,new_owner_x:value.newOwnerX,new_owner_y:value.newOwnerY,
   new_approval_x:value.newApprovalX,new_approval_y:value.newApprovalY}).signingBytes;
 }else if(name==='FinalizeRecovery'&&value.recoveryId!=='0x'+'0'.repeat(64)){
  signingBytes=buildRecoveryFinalizeV3({chain_id:String(domain.chainId??1),wallet:domain.verifyingContract??wallet.toString(),
   recovery_nonce:String(value.nonce),deadline:String(value.deadline),recovery_id:value.recoveryId}).signingBytes;
 }
 const raw=sign('sha256',Buffer.from(signingBytes.slice(2),'hex'),{key:k.privateKey,dsaEncoding:'ieee-p1363'});
 const n=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
 let s=BigInt('0x'+raw.subarray(32).toString('hex'));if(s>n/2n)s=n-s;
 return '0x'+raw.subarray(0,32).toString('hex')+s.toString(16).padStart(64,'0');
}
const teeTypes={TeeExecution:[{name:'wallet',type:'address'},{name:'dataHash',type:'bytes32'},{name:'nonce',type:'uint256'},{name:'deadline',type:'uint256'},{name:'policyDigest',type:'bytes32'}]};
async function fixture(){
 const common=new Common({chain:Mainnet,hardfork:Hardfork.Cancun}),vm=await createVM({common});let now=1000n;
 await vm.stateManager.putAccount(caller,new Account(0n,10n**24n));
 async function raw(to,data,who=caller){return vm.evm.runCall({caller:who,to,data:hexToBytes(data),gasLimit:90000000n,
  block:createBlock({header:{number:1n,timestamp:now,gasLimit:100000000n,baseFeePerGas:0n}},{common})});}
 async function deploy(name,args=[]){const a=art(name),r=await raw(undefined,'0x'+a.evm.bytecode.object+new Interface(a.abi).encodeDeploy(args).slice(2));assert.equal(r.execResult.exceptionError,undefined,bytesToHex(r.execResult.returnValue));return r.createdAddress;}
 async function call(to,name,method,args=[],ok=true,who=caller){const iface=new Interface(art(name).abi),r=await raw(to,iface.encodeFunctionData(method,args),who);
  if(ok)assert.equal(r.execResult.exceptionError,undefined,bytesToHex(r.execResult.returnValue));else assert.ok(r.execResult.exceptionError,'expected revert: '+method);
  return r.execResult.exceptionError?null:iface.decodeFunctionResult(method,bytesToHex(r.execResult.returnValue));}
 const owner=key(),approval=key(),guardian=key(),nextOwner=key(),nextApproval=key(),tee=Wallet.createRandom(),policy=keccak256('0x123456');
 const factory=await deploy('TeeWalletFactoryV3',[caller.toString(),tee.address,policy,86400n,86400n]);
 const gateway=addr((await call(factory,'TeeWalletFactoryV3','gateway'))[0]);
 const createArgs=['0x'+'a'.repeat(64),owner.x,owner.y,approval.x,approval.y];
 const wallet=addr((await call(factory,'TeeWalletFactoryV3','create',createArgs))[0]);
 const iface=new Interface(art('RecoverableDeviceWalletV3').abi);
 const read=async(method,args=[])=>call(wallet,'RecoverableDeviceWalletV3',method,args);
 async function relay(method,args,ok=true,signer=tee){const data=iface.encodeFunctionData(method,args),deadline=now+200n;
  const sig=await signer.signTypedData({name:'I-Mortal TEE Execution',version:'2',chainId:1,verifyingContract:gateway.toString()},teeTypes,
   {wallet:wallet.toString(),dataHash:keccak256(data),nonce:(await call(gateway,'TeeExecutionGatewayV2','nonces',[wallet.toString()]))[0],deadline,policyDigest:policy});
  return call(gateway,'TeeExecutionGatewayV2','execute',[wallet.toString(),data,deadline,sig],ok);}
 async function setGuardian(enabled=true,k=guardian,ok=true,signer=owner){const deadline=now+100n;
  const value={x:k.x,y:k.y,enabled,epoch:(await read('ownerEpoch'))[0],nonce:(await read('ownerNonce'))[0],deadline};
  return relay('setRecoveryDevice',[k.x,k.y,enabled,deadline,signature('RecoveryDevice',value,signer,wallet)],ok);}
 async function requestArgs(g=guardian,o=nextOwner,a=nextApproval){const deadline=now+100n;
  const value={guardianX:g.x,guardianY:g.y,newOwnerX:o.x,newOwnerY:o.y,newApprovalX:a.x,newApprovalY:a.y,
   epoch:(await read('ownerEpoch'))[0],nonce:(await read('recoveryNonce'))[0],deadline,policyDigest:policy};
  return [g.x,g.y,[o.x,o.y,a.x,a.y],deadline,signature('RequestRecovery',value,g,wallet),signature('RequestRecovery',value,o,wallet),signature('RequestRecovery',value,a,wallet)];}
 async function finalizeArgs(o=nextOwner,a=nextApproval){const deadline=now+100n,pending=await read('pendingRecovery');
  const value={recoveryId:pending.id,nonce:(await read('recoveryNonce'))[0],deadline};
  return [deadline,signature('FinalizeRecovery',value,o,wallet),signature('FinalizeRecovery',value,a,wallet)];}
 async function unfreeze(k=nextOwner,ok=true){const deadline=now+100n,value={frozen:false,nonce:(await read('ownerNonce'))[0],deadline};
  return relay('setFrozen',[false,deadline,signature('Freeze',value,k,wallet)],ok);}
 async function cancel(byOwner=true,k=owner,ok=true){const deadline=now+100n,value={recoveryId:(await read('pendingRecovery')).id,nonce:(await read('recoveryNonce'))[0],deadline};
  return relay('cancelRecovery',[byOwner,deadline,signature('CancelRecovery',value,k,wallet)],ok);}
 return {vm,wallet,factory,gateway,owner,approval,guardian,nextOwner,nextApproval,tee,policy,createArgs,iface,read,call,deploy,relay,setGuardian,requestArgs,finalizeArgs,unfreeze,cancel,
  time:()=>now,setTime:t=>now=t};
}

test('V3 deterministic address, fixed TEE gate, bytecode limits and authorized guardian enrollment',async()=>{
 const f=await fixture();assert.equal((await f.call(f.factory,'TeeWalletFactoryV3','predict',f.createArgs))[0].toLowerCase(),f.wallet.toString());
 for(const name of ['RecoverableDeviceWalletV3','TeeWalletFactoryV3'])assert.ok(art(name).evm.deployedBytecode.object.length/2<=24576,name);
 await f.setGuardian(true,f.guardian,false,f.approval);await f.setGuardian();
 await f.setGuardian(true,f.guardian,false);
 await f.call(f.wallet,'RecoverableDeviceWalletV3','setRecoveryDevice',[f.nextOwner.x,f.nextOwner.y,true,1100n,'0x'],false);
 await f.call(f.factory,'TeeWalletFactoryV3','create',['0x'+'b'.repeat(64),...f.createArgs.slice(1)],false,other);
});

test('recovery preserves original address and assets, replaces lost keys and permits withdrawal with the new device',async()=>{
 const f=await fixture(),token=await f.deploy('RecoveryToken');
 await f.call(token,'RecoveryToken','mint',[f.wallet.toString(),1000n]);
 const account=await f.vm.stateManager.getAccount(f.wallet);account.balance=10000n;await f.vm.stateManager.putAccount(f.wallet,account);
 await f.setGuardian();await f.relay('requestRecovery',await f.requestArgs());
 assert.equal((await f.read('frozen'))[0],true);
 await f.relay('finalizeRecovery',await f.finalizeArgs(),false);
 await f.unfreeze(f.owner,false);
 const pending=await f.read('pendingRecovery');f.setTime(pending.readyAt);
 await f.relay('finalizeRecovery',await f.finalizeArgs());
 assert.equal((await f.read('ownerX'))[0],f.nextOwner.x);assert.equal((await f.read('approvalX'))[0],f.nextApproval.x);
 assert.equal((await f.call(token,'RecoveryToken','balanceOf',[f.wallet.toString()]))[0],1000n);
 assert.equal((await f.vm.stateManager.getAccount(f.wallet)).balance,10000n);
 assert.equal((await f.read('frozen'))[0],true);assert.equal((await f.read('recoveryDeviceCount'))[0],0n);
 await f.unfreeze(f.owner,false);await f.unfreeze();
 const data=new Interface(art('RecoveryToken').abi).encodeFunctionData('transfer',[other.toString(),40n]),deadline=f.time()+100n;
 const value={target:token.toString(),value:0n,dataHash:keccak256(data),nonce:(await f.read('deviceNonce'))[0],deadline};
 await f.relay('executeDevice',[token.toString(),0n,data,deadline,signature('DeviceCall',value,f.approval,f.wallet)],false);
 await f.relay('executeDevice',[token.toString(),0n,data,deadline,signature('DeviceCall',value,f.nextApproval,f.wallet)]);
 assert.equal((await f.call(token,'RecoveryToken','balanceOf',[other.toString()]))[0],40n);
 assert.equal((await f.call(token,'RecoveryToken','balanceOf',[f.wallet.toString()]))[0],960n);
});

test('no recovery without a pre-enrolled linked device, fresh replacement proofs and valid TEE authorization',async()=>{
 const f=await fixture();await f.relay('requestRecovery',await f.requestArgs(),false);await f.setGuardian();
 const good=await f.requestArgs();
 for(const index of [4,5,6]){const bad=[...good];bad[index]='0x';await f.relay('requestRecovery',bad,false);}
 await f.relay('requestRecovery',good,false,Wallet.createRandom());
 await assert.rejects(()=>f.requestArgs(f.guardian,f.nextOwner,f.nextOwner),/SEPARATE_RECOVERY_KEYS_REQUIRED/);
 await f.relay('requestRecovery',await f.requestArgs(f.guardian,f.owner,f.nextApproval),false);
 await f.relay('requestRecovery',good);
 await f.relay('requestRecovery',good,false);
 for(const method of ['requestRecovery','finalizeRecovery','cancelRecovery']){
  const args=method==='requestRecovery'?good:method==='finalizeRecovery'?await f.finalizeArgs():[true,f.time()+100n,'0x'];
  await f.call(f.wallet,'RecoverableDeviceWalletV3',method,args,false);
 }
});

test('cancellation by owner or initiating linked device stays frozen; unrelated keys and replay are rejected',async()=>{
 for(const byOwner of [true,false]){
  const f=await fixture();await f.setGuardian();await f.relay('requestRecovery',await f.requestArgs());
  await f.cancel(byOwner,f.nextOwner,false);await f.cancel(byOwner,byOwner?f.owner:f.guardian);
  assert.equal((await f.read('pendingRecovery')).id,'0x'+'0'.repeat(64));assert.equal((await f.read('frozen'))[0],true);
  await f.cancel(byOwner,byOwner?f.owner:f.guardian,false);
  await f.relay('finalizeRecovery',await f.finalizeArgs(),false);
 }
});

test('revoked linked key cannot finalize, recover again or be silently re-enabled',async()=>{
 const f=await fixture();await f.setGuardian();await f.relay('requestRecovery',await f.requestArgs());
 await f.setGuardian(false);const p=await f.read('pendingRecovery');f.setTime(p.readyAt);
 await f.relay('finalizeRecovery',await f.finalizeArgs(),false);await f.cancel();
 await f.setGuardian(true,f.guardian,false);await f.relay('requestRecovery',await f.requestArgs(),false);
});

test('expired recovery can be replaced but old proofs cannot be reused',async()=>{
 const f=await fixture();await f.setGuardian();const first=await f.requestArgs();await f.relay('requestRecovery',first);
 const p=await f.read('pendingRecovery');f.setTime(p.expiresAt);
 await f.relay('finalizeRecovery',await f.finalizeArgs(),false);
 await f.relay('requestRecovery',first,false);
 await f.relay('requestRecovery',await f.requestArgs());
 const second=await f.read('pendingRecovery');assert.notEqual(second.id,p.id);assert.ok(second.readyAt>p.readyAt);
});

test('all pre-recovery agents stay invalid even after recovered owner unfreezes',async()=>{
 const f=await fixture(),a=await f.deploy('RecoveryToken'),b=await f.deploy('RecoveryToken'),adapter=await f.deploy('RecoveryAdapter');
 await f.call(a,'RecoveryToken','mint',[f.wallet.toString(),100n]);
 const id='0x'+'7'.repeat(64),p={agent:f.gateway.toString(),adapter:adapter.toString(),adapterCodeHash:keccak256(await f.vm.stateManager.getCode(adapter)),
  tokenIn:a.toString(),tokenOut:b.toString(),perTrade:10n,totalBudget:100n,spent:0n,validUntil:f.time()+500000n,minimumRateX18:10n**18n,revoked:false};
 const deadline=f.time()+100n,value={id,...p,nonce:0n,deadline};
 await f.relay('grantSession',[id,p,deadline,signature('AgentSession',value,f.approval,f.wallet)]);
 await f.setGuardian();await f.relay('requestRecovery',await f.requestArgs());
 await f.relay('executeAgentSwap',[id,1n,1n,'0x'],false);
 f.setTime((await f.read('pendingRecovery')).readyAt);await f.relay('finalizeRecovery',await f.finalizeArgs());await f.unfreeze();
 await f.relay('executeAgentSwap',[id,1n,1n,'0x'],false);
 assert.equal((await f.call(a,'RecoveryToken','balanceOf',[f.wallet.toString()]))[0],100n);
});

test('request signatures reject cross-chain domains and finalization requires both fresh replacement signatures',async()=>{
 const f=await fixture();await f.setGuardian();const good=await f.requestArgs();
 const value={guardianX:good[0],guardianY:good[1],newOwnerX:good[2][0],newOwnerY:good[2][1],newApprovalX:good[2][2],newApprovalY:good[2][3],
  epoch:(await f.read('ownerEpoch'))[0],nonce:(await f.read('recoveryNonce'))[0],deadline:good[3],policyDigest:f.policy};
 const wrong=[...good];wrong[4]=signature('RequestRecovery',value,f.guardian,f.wallet,{chainId:2});
 await f.relay('requestRecovery',wrong,false);await f.relay('requestRecovery',good);
 f.setTime((await f.read('pendingRecovery')).readyAt);
 const final=await f.finalizeArgs();
 for(const index of [1,2]){const bad=[...final];bad[index]='0x';await f.relay('finalizeRecovery',bad,false);}
 await f.relay('finalizeRecovery',final);
 await f.relay('finalizeRecovery',final,false);
 await f.relay('requestRecovery',await f.requestArgs(),false);
});

test('even valid owner, guardian and replacement signatures cannot bypass the TEE gateway',async()=>{
 const f=await fixture(),deadline=f.time()+100n;
 const device={x:f.guardian.x,y:f.guardian.y,enabled:true,epoch:1n,nonce:0n,deadline};
 await f.call(f.wallet,'RecoverableDeviceWalletV3','setRecoveryDevice',[f.guardian.x,f.guardian.y,true,deadline,signature('RecoveryDevice',device,f.owner,f.wallet)],false);
 await f.setGuardian();const request=await f.requestArgs();
 await f.call(f.wallet,'RecoverableDeviceWalletV3','requestRecovery',request,false);
 await f.relay('requestRecovery',request);
 const pending=await f.read('pendingRecovery'),cancelValue={recoveryId:pending.id,nonce:(await f.read('recoveryNonce'))[0],deadline};
 await f.call(f.wallet,'RecoverableDeviceWalletV3','cancelRecovery',[true,deadline,signature('CancelRecovery',cancelValue,f.owner,f.wallet)],false);
 f.setTime(pending.readyAt);const final=await f.finalizeArgs();
 await f.call(f.wallet,'RecoverableDeviceWalletV3','finalizeRecovery',final,false);
 await f.relay('finalizeRecovery',final);
});

test('after completed recovery the original owner cannot re-enroll guardians or rotate approval, even with fresh TEE permits',async()=>{
 const f=await fixture();await f.setGuardian();await f.relay('requestRecovery',await f.requestArgs());
 f.setTime((await f.read('pendingRecovery')).readyAt);await f.relay('finalizeRecovery',await f.finalizeArgs());
 await f.setGuardian(true,f.guardian,false,f.owner);
 const rotated=key(),deadline=f.time()+100n,value={x:rotated.x,y:rotated.y,nonce:(await f.read('ownerNonce'))[0],deadline};
 await f.relay('rotateApproval',[rotated.x,rotated.y,deadline,signature('RotateApproval',value,f.owner,f.wallet)],false);
 await f.relay('rotateApproval',[rotated.x,rotated.y,deadline,signature('RotateApproval',value,f.nextOwner,f.wallet)]);
 await f.unfreeze(f.owner,false);await f.unfreeze();
 assert.equal((await f.read('ownerX'))[0],f.nextOwner.x);assert.equal((await f.read('approvalX'))[0],rotated.x);
});
