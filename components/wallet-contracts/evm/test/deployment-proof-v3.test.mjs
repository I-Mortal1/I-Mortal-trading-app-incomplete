import {verifyV3DeploymentWorkerRequest} from '../../custody/deployment-worker-v3.mjs';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
// Local EVM + actual Merkle proofs; software keys and SYNTHETIC finality only.
import test,{before} from 'node:test';import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,sign} from 'node:crypto';
import {Interface,TypedDataEncoder,Wallet,concat,encodeRlp,getBytes,hexlify,keccak256,toBeHex,zeroPadValue} from 'ethers';
import {createVM} from '@ethereumjs/vm';import {Common,Mainnet,Hardfork} from '@ethereumjs/common';import {createBlock} from '@ethereumjs/block';
import {Account,createAddressFromString as addr,hexToBytes,bytesToHex} from '@ethereumjs/util';
import {getMerkleStateProof} from '@ethereumjs/statemanager';import {createMPT,createMerkleProof} from '@ethereumjs/mpt';
import {compile} from '../compile.mjs';import {buildV3DeploymentRelease} from '../release-v3.mjs';
import {deploymentProofFixture} from '../../custody/deployment-proof-fixture.mjs';
const {createV3DeploymentProofVerifier,publicDeploymentDigest:digest}=await deploymentProofFixture(process.argv[2]);
const release=buildV3DeploymentRelease(compile());const artifact=name=>release.contracts[name],word=v=>zeroPadValue(toBeHex(v),32);
function pair(){const k=generateKeyPairSync('ec',{namedCurve:'prime256v1'}),raw=k.publicKey.export({format:'der',type:'spki'});
 return {privateKey:k.privateKey,spki:raw.toString('base64'),fingerprint:createHash('sha256').update(raw).digest('hex')};}
async function fixture(){
 const common=new Common({chain:Mainnet,hardfork:Hardfork.Cancun}),vm=await createVM({common}),developer=Wallet.createRandom(),tee=Wallet.createRandom(),caller=addr(developer.address.toLowerCase());
 await vm.stateManager.putAccount(caller,new Account(0n,10n**24n));
 const block=createBlock({header:{number:1n,timestamp:1000n,gasLimit:100000000n,baseFeePerGas:0n}},{common});
 async function raw(to,data){const r=await vm.evm.runCall({caller,to,data:hexToBytes(data),gasLimit:90000000n,block});
  assert.equal(r.execResult.exceptionError,undefined,bytesToHex(r.execResult.returnValue));return r;}
 const art=artifact('TeeWalletFactoryV3'),iface=new Interface(art.abi),policy='0x'+'a'.repeat(64);
 const deployed=await raw(undefined,art.creationCode+iface.encodeDeploy([developer.address,tee.address,policy,86400,86400]).slice(2)),factory=deployed.createdAddress.toString();
 const configuration={chain_id:1,network_set:'mainnet',genesis_hash:'b'.repeat(64),factory_address:factory,
  developer_address:developer.address.toLowerCase(),tee_signer_address:tee.address.toLowerCase(),recovery_policy_digest:policy.slice(2),recovery_delay:86400,recovery_window:86400};
 const finality={current:true,hashes:new Set(),async verifyFinalizedHeader(r){await r.authorize();return this.current&&r.chain_id===1&&r.genesis_hash===configuration.genesis_hash&&this.hashes.has(r.block_hash);}};
 const verifier=createV3DeploymentProofVerifier({release,configuration,finality}),owner=pair(),approval=pair();
 const binding={account_ref:'c'.repeat(64),device_ref:'d'.repeat(64),registration_ref:'e'.repeat(64),profile_digest:digest(verifier.profile),chain_id:1,network_set:'mainnet',
  owner_spki:owner.spki,approval_spki:approval.spki,owner_fingerprint:owner.fingerprint,approval_fingerprint:approval.fingerprint,
  salt:digest({protocol:'imortal-device-wallet-salt-v1',account_ref:'c'.repeat(64),network_set:'mainnet'})};
 const plan=verifier.prepare(binding),created=await raw(addr(factory),plan.create_calldata);
 assert.equal(iface.decodeFunctionResult('create',bytesToHex(created.execResult.returnValue))[0].toLowerCase(),plan.wallet_address);
 const tx=await developer.signTransaction({type:2,chainId:1,to:factory,value:0,data:plan.create_calldata,nonce:1,gasLimit:8000000,maxFeePerGas:1,maxPriorityFeePerGas:0});
 const index=encodeRlp('0x'),txTrie=await createMPT();await txTrie.put(getBytes(index),getBytes(tx));
 const logs=created.execResult.logs.map(([a,t,d])=>[hexlify(a),t.map(hexlify),hexlify(d)]);
 const receipt=concat(['0x02',encodeRlp(['0x01',toBeHex(created.execResult.executionGasUsed),'0x'+'0'.repeat(512),logs])]);
 const receiptTrie=await createMPT();await receiptTrie.put(getBytes(index),getBytes(receipt));
 async function bundle(requests=plan.proof_requests){
  const accounts=[];
  for(const r of requests){const a=addr(r.address),proof=await getMerkleStateProof(vm.stateManager,a,r.storage_slots.map(getBytes));
   accounts.push({address:r.address,code:hexlify(await vm.stateManager.getCode(a)),account_proof:proof.accountProof,
    storage_proof:proof.storageProof.map(p=>({slot:word(BigInt(p.key)),proof:p.proof}))});}
  const header=encodeRlp(['0x'+'1'.repeat(64),'0x'+'2'.repeat(64),'0x'+'0'.repeat(40),hexlify(await vm.stateManager.getStateRoot()),
   hexlify(txTrie.root()),hexlify(receiptTrie.root()),'0x'+'0'.repeat(512),'0x','0x01','0x05f5e100','0x01','0x03e8','0x','0x'+'0'.repeat(64),'0x'+'0'.repeat(16)]);
  const hash=keccak256(header).slice(2);finality.hashes.add(hash);
  return {evidence:{wallet_address:plan.wallet_address,transaction_hash:keccak256(tx).slice(2),block_hash:hash,block_number:1},
   proofBundle:{header_rlp:header,transaction:{raw:tx,index:0,proof:(await createMerkleProof(txTrie,getBytes(index))).map(hexlify)},
    receipt:{raw:receipt,proof:(await createMerkleProof(receiptTrie,getBytes(index))).map(hexlify)},accounts}};
 }
 async function guardianBundle(guardian){
  const enrollment=verifier.prepareRecoveryDeviceEnrollment(binding,guardian),collected=await bundle(enrollment.proof_requests);
  delete collected.evidence.transaction_hash;delete collected.proofBundle.transaction;delete collected.proofBundle.receipt;
  return {binding,guardian,expectedProfile:verifier.profile,...collected,authorize:async()=>true};
 }
 const collected=await bundle();let calls=0;
 async function enrollGuardian(){
  const g=pair(),guardian={device_ref:'f'.repeat(64),spki:g.spki,fingerprint:g.fingerprint};
  const j=g.privateKey.export({format:'jwk'}),x=hexlify(Buffer.from(j.x,'base64url')),y=hexlify(Buffer.from(j.y,'base64url'));
  const types={RecoveryDevice:[{name:'x',type:'bytes32'},{name:'y',type:'bytes32'},{name:'enabled',type:'bool'},
   {name:'epoch',type:'uint256'},{name:'nonce',type:'uint256'},{name:'deadline',type:'uint256'}]};
  const h=TypedDataEncoder.hash({name:'I-Mortal Recoverable Device Wallet',version:'3',chainId:1,verifyingContract:plan.wallet_address},
   types,{x,y,enabled:true,epoch:1,nonce:0,deadline:1100});
  const sig=sign('sha256',getBytes(h),{key:owner.privateKey,dsaEncoding:'ieee-p1363'});
  const n=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  let v=BigInt(hexlify(sig.subarray(32)));if(v>n/2n)v=n-v;
  const signature=concat([sig.subarray(0,32),getBytes(word(v))]);
  const wi=new Interface(artifact('RecoverableDeviceWalletV3').abi),gi=new Interface(artifact('TeeExecutionGatewayV2').abi);
  const gateway=(await raw(addr(factory),iface.encodeFunctionData('gateway',[]))).execResult.returnValue;
  const gateAddress=iface.decodeFunctionResult('gateway',bytesToHex(gateway))[0];
  const data=wi.encodeFunctionData('setRecoveryDevice',[x,y,true,1100,signature]);
  const permit=await tee.signTypedData({name:'I-Mortal TEE Execution',version:'2',chainId:1,verifyingContract:gateAddress},
   {TeeExecution:[{name:'wallet',type:'address'},{name:'dataHash',type:'bytes32'},{name:'nonce',type:'uint256'},
    {name:'deadline',type:'uint256'},{name:'policyDigest',type:'bytes32'}]},
   {wallet:plan.wallet_address,dataHash:keccak256(data),nonce:0,deadline:1100,policyDigest:policy});
  await raw(addr(gateAddress),gi.encodeFunctionData('execute',[plan.wallet_address,data,1100,permit]));
  const enrollment=verifier.prepareRecoveryDeviceEnrollment(binding,guardian),collected=await bundle(enrollment.proof_requests);
  delete collected.evidence.transaction_hash;
  delete collected.proofBundle.transaction;delete collected.proofBundle.receipt;
  return {binding,guardian,expectedProfile:verifier.profile,...collected,authorize:async()=>true};
 }
 return {vm,verifier,configuration,binding,plan,finality,bundle,enrollGuardian,guardianBundle,calls:()=>calls,
  args:()=>({binding,expectedProfile:verifier.profile,...structuredClone(collected),authorize:async()=>{calls++;return true;}})};
}
let base;before(async()=>{base=await fixture();},{timeout:30000});
async function denied(change){const a=base.args();change(a);await assert.rejects(base.verifier.verifyPublicDeployment(a),/^Error: DEVICE_WALLET_DEPLOYMENT_PROOF_DENIED$/);}
test('public planner matches real V3 CREATE2 execution and issues no capability',async()=>{
 const r=await base.verifier.verifyPublicDeployment(base.args());assert.equal(r.wallet_address,base.plan.wallet_address);assert.equal(r.verified,true);
 assert.equal(r.can_transact,false);assert.equal(base.plan.deployment_confirmed,false);assert.ok(base.calls()>20);
});
test('account salt, key identity and release profile are exact',()=>{
 for(const b of [{...base.binding,salt:'1'.repeat(64)},{...base.binding,owner_fingerprint:'1'.repeat(64)},
  {...base.binding,approval_spki:base.binding.owner_spki,approval_fingerprint:base.binding.owner_fingerprint},
  {...base.binding,profile_digest:'1'.repeat(64)},{...base.binding,account_ref:'f'.repeat(64)}])assert.throws(()=>base.verifier.prepare(b));
});
test('independent finality and true authorization are mandatory',async()=>{
 assert.throws(()=>createV3DeploymentProofVerifier({release,configuration:base.configuration}),/FINALITY/);
 await denied(a=>a.authorize=async()=>false);await denied(a=>a.authorize=async()=>undefined);await denied(a=>delete a.authorize);
});
test('wrong chain profile, block and predicted address are denied',async()=>{
 for(const [k,v] of [['wallet_address','0x'+'1'.repeat(40)],['block_number',2],['block_hash','f'.repeat(64)]])await denied(a=>a.evidence[k]=v);
 await denied(a=>a.expectedProfile={...a.expectedProfile,chain_id:2});
});
test('transaction and receipt inclusion proofs cannot be swapped',async()=>{
 await denied(a=>a.proofBundle.transaction.proof=[]);await denied(a=>a.proofBundle.receipt.proof=[]);
 await denied(a=>a.proofBundle.transaction.index=1);await denied(a=>a.proofBundle.header_rlp='0xc0');
});
test('signed calldata and event bytes cannot be altered',async()=>{
 await denied(a=>a.proofBundle.transaction.raw=a.proofBundle.transaction.raw.slice(0,-2)+(parseInt(a.proofBundle.transaction.raw.slice(-2),16)^1).toString(16).padStart(2,'0'));
 await denied(a=>a.proofBundle.receipt.raw=a.proofBundle.receipt.raw.slice(0,-2)+(parseInt(a.proofBundle.receipt.raw.slice(-2),16)^1).toString(16).padStart(2,'0'));
});
test('account proof, code and storage proof tampering is rejected',async()=>{
 await denied(a=>a.proofBundle.accounts[0].account_proof=[]);await denied(a=>a.proofBundle.accounts[0].code='0x00');
 await denied(a=>a.proofBundle.accounts[2].storage_proof[0].proof=[]);await denied(a=>a.proofBundle.accounts[2].storage_proof[0].slot='0x'+'f'.repeat(64));
});
test('all contracts and every requested storage slot must be proven',async()=>{
 await denied(a=>a.proofBundle.accounts.pop());await denied(a=>a.proofBundle.accounts[1]=a.proofBundle.accounts[0]);
 await denied(a=>a.proofBundle.accounts[2].storage_proof.pop());await denied(a=>a.proofBundle.accounts[2].storage_proof.push(a.proofBundle.accounts[2].storage_proof[0]));
});
test('proof schema and size are bounded',async()=>{
 await denied(a=>a.proofBundle.extra='unsupported');await denied(a=>a.proofBundle.header_rlp='0x'+'00'.repeat(300000));
 await denied(a=>a.proofBundle.transaction.proof=new Array(65).fill('0x80'));
});
test('request identity is snapshotted before asynchronous authorization',async()=>{
 const a=base.args();a.binding={...a.binding};let changed=false;
 a.authorize=async()=>{if(!changed){changed=true;a.binding.salt='f'.repeat(64);a.evidence.block_hash='f'.repeat(64);a.proofBundle.accounts.length=0;}return true;};
 assert.equal((await base.verifier.verifyPublicDeployment(a)).verified,true);
});
test('deep and accessor inputs are denied before callbacks',async()=>{
 let calls=0;const a=base.args();a.authorize=async()=>{calls++;return true;};
 let deep={};for(let i=0;i<40;i++)deep={nested:deep};a.proofBundle=deep;
 await assert.rejects(base.verifier.verifyPublicDeployment(a),/PROOF_DENIED/);assert.equal(calls,0);
 const b=base.args();Object.defineProperty(b.proofBundle,'trap',{enumerable:true,get(){throw Error('must not execute');}});
 await assert.rejects(base.verifier.verifyPublicDeployment(b),/PROOF_DENIED/);
});
test('finality revocation and verifier rebinding deny publication',async()=>{
 base.finality.current=false;await denied(()=>{});base.finality.current=true;
 const original=base.finality.verifyFinalizedHeader;base.finality.verifyFinalizedHeader=async()=>true;await denied(()=>{});base.finality.verifyFinalizedHeader=original;
});
test('authority loss mid-proof denies publication',async()=>{let calls=0;await denied(a=>a.authorize=async()=>++calls<12);});
function workerRequest(){const a=base.args();return {protocol:'imortal-v3-deployment-worker-input-v1',configuration:base.configuration,
 binding:a.binding,expectedProfile:a.expectedProfile,evidence:a.evidence,proofBundle:a.proofBundle,
 approved_header:{chain_id:base.configuration.chain_id,genesis_hash:base.configuration.genesis_hash,
 header_rlp:a.proofBundle.header_rlp,block_hash:a.evidence.block_hash,block_number:a.evidence.block_number}};}
test('public worker binds exact request and independently approved header',async()=>{
 const request=workerRequest();const r=await verifyV3DeploymentWorkerRequest({release,request,authorize:async()=>true});
 assert.equal(r.request_digest,digest(request));assert.equal(r.verified,true);assert.equal(r.can_transact,false);
 request.approved_header.block_hash='f'.repeat(64);
 await assert.rejects(verifyV3DeploymentWorkerRequest({release,request,authorize:async()=>true}),/WORKER_DENIED/);
});
test('public worker denies envelope mutation during authorization',async()=>{
 const request=workerRequest();let changed=false;
 await assert.rejects(verifyV3DeploymentWorkerRequest({release,request,authorize:async()=>{
  if(!changed){changed=true;request.approved_header.block_hash='f'.repeat(64);}return true;
 }}),/WORKER_DENIED/);
});
test('Python registration adapter verifies EVM proofs through the pinned worker transport',async()=>{
 const source=fileURLToPath(new URL('../../../tee-wallet-custody',import.meta.url));
 const module=fileURLToPath(new URL('../../custody/deployment-worker-v3.mjs',import.meta.url));
 const python=`import json,sys,tempfile,hashlib
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from imortal_custody.evm_deployment import ProtectedV3DeploymentVerifier
wire=json.load(sys.stdin);req=wire['request']
class Source:
 def collect_public_deployment_proof(self,**kw):
  assert kw['authorize']() is True
  return req['proofBundle']
class Finality:
 def verify_finalized_header(self,authorize,**header):
  assert authorize() is True
  return header==req['approved_header'] # SYNTHETIC consensus fixture
from imortal_custody.evm_worker_transport import PinnedV3DeploymentWorker
from imortal_custody.common import canonical
class Runtime:
 def verify_current(self,runtime_root,identity,authorize):
  return authorize() # SYNTHETIC runtime enrollment, not hardware attestation
root=Path(sys.argv[3]).parent.parent
sha=lambda path:hashlib.sha256(Path(path).read_bytes()).hexdigest()
with tempfile.TemporaryDirectory(dir=root,prefix='.worker-integration-') as temp:
 release=Path(temp)/'release.json';release.write_bytes(canonical(wire['release']))
 worker=PinnedV3DeploymentWorker(runtime_root=str(root),runtime_digest='1'*64,node_path=sys.argv[2],node_sha256=sha(sys.argv[2]),script_sha256=sha(root/'custody/deployment-worker-cli-v3.mjs'),release_path=str(release),release_sha256=sha(release),configuration=req['configuration'],runtime_authority=Runtime(),timeout_seconds=30)
 worker._readonly=lambda path:True # Explicit synthetic mount for software test only
 v=ProtectedV3DeploymentVerifier(profile=req['expectedProfile'],configuration=req['configuration'],proof_source=Source(),worker=worker,finality=Finality())
 assert v.verify_public_deployment(binding=req['binding'],profile=req['expectedProfile'],evidence=req['evidence'],authorize=lambda:None) is True
print('protected adapter software integration passed')`;
 const result=await new Promise((resolve,reject)=>{
  const child=spawn('/tmp/imortal-auth-adapter-venv/bin/python',['-c',python,source,process.execPath,module],
   {env:{PATH:'/usr/bin:/bin',LANG:'C'},stdio:['pipe','pipe','pipe']});
  let stdout='',stderr='';const timeout=setTimeout(()=>{child.kill('SIGKILL');reject(Error('integration timeout'));},45000);
  child.on('error',e=>{clearTimeout(timeout);reject(e);});
  child.stdout.on('data',d=>{stdout+=d;if(stdout.length>2000000)child.kill('SIGKILL');});
  child.stderr.on('data',d=>{stderr+=d;if(stderr.length>2000000)child.kill('SIGKILL');});
  child.on('close',status=>{clearTimeout(timeout);resolve({status,stdout,stderr});});
  child.stdin.on('error',()=>{});child.stdin.end(JSON.stringify({release,request:workerRequest()}));
 });
 assert.equal(result.status,0,result.stderr);assert.match(result.stdout,/software integration passed/);
});
test('even a new authenticated state root cannot conceal incorrect owner keys',async()=>{
 const s=artifact('RecoverableDeviceWalletV3').storageLayout.storage.find(s=>s.label==='ownerX');
 await base.vm.stateManager.putStorage(addr(base.plan.wallet_address),getBytes(word(BigInt(s.slot))),getBytes(word(1)));
 const changed=await base.bundle();await assert.rejects(base.verifier.verifyPublicDeployment({...base.args(),...changed}),/PROOF_DENIED/);
});

test('first guardian enrollment is proven from actual gateway execution and Merkle state',async()=>{
 const f=await fixture(),a=await f.enrollGuardian();
 const result=await f.verifier.verifyRecoveryDeviceEnrollment(a);
 assert.equal(result.verified,true);assert.equal(result.recovery_activated,false);assert.equal(result.can_transact,false);
 for(const mutate of [b=>b.guardian.device_ref=b.binding.device_ref,b=>b.guardian.spki=b.binding.owner_spki,
  b=>b.evidence.block_number++,b=>b.expectedProfile.chain_id++,b=>b.proofBundle.accounts.pop(),
  b=>b.proofBundle.accounts[2].storage_proof.pop(),b=>b.proofBundle.accounts[2].code='0x00',
  b=>b.proofBundle.accounts[2].account_proof=[],b=>b.authorize=async()=>false]){
  const b={...structuredClone({...a,authorize:undefined}),authorize:a.authorize};mutate(b);
  await assert.rejects(f.verifier.verifyRecoveryDeviceEnrollment(b),/ENROLLMENT_PROOF_DENIED/);
 }
 f.finality.current=false;await assert.rejects(f.verifier.verifyRecoveryDeviceEnrollment(a),/ENROLLMENT_PROOF_DENIED/);
});
test('initial deployment proof cannot masquerade as guardian enrollment',async()=>{
 const g=pair(),a=base.args();delete a.evidence.transaction_hash;delete a.proofBundle.transaction;delete a.proofBundle.receipt;
 a.guardian={device_ref:'f'.repeat(64),spki:g.spki,fingerprint:g.fingerprint};
 await assert.rejects(base.verifier.verifyRecoveryDeviceEnrollment(a),/ENROLLMENT_PROOF_DENIED/);
});

test('new authenticated roots with revoked guardians, changed epochs or frozen wallets are denied',async()=>{
 const f=await fixture(),a=await f.enrollGuardian(),plan=f.verifier.prepareRecoveryDeviceEnrollment(f.binding,a.guardian);
 const layout=artifact('RecoverableDeviceWalletV3').storageLayout.storage;
 const revoked=layout.find(q=>q.label==='recoveryDeviceRevoked');
 // The last requested mapping slot is the guardian revocation bit.
 const revokedSlot=plan.proof_requests.at(-1).storage_slots.at(-1);
 assert.ok(revoked);
 for(const [slot,value] of [[revokedSlot,1n],[word(BigInt(layout.find(q=>q.label==='ownerEpoch').slot)),2n],
  [word(BigInt(layout.find(q=>q.label==='frozen').slot)),1n]]){
  await f.vm.stateManager.checkpoint();
  const prior=await f.vm.stateManager.getStorage(addr(plan.wallet_address),getBytes(slot));
  const field=layout.find(q=>q.label==='frozen');
  const bits=slot===word(BigInt(field.slot))?BigInt(field.offset*8):0n;
  const old=prior.length?BigInt(hexlify(prior)):0n;
  await f.vm.stateManager.putStorage(addr(plan.wallet_address),getBytes(slot),getBytes(word(old|(value<<bits))));
  const changed=await f.guardianBundle(a.guardian);
  await assert.rejects(f.verifier.verifyRecoveryDeviceEnrollment(changed),/ENROLLMENT_PROOF_DENIED/);
  await f.vm.stateManager.revert();
 }
 let calls=0;await assert.rejects(f.verifier.verifyRecoveryDeviceEnrollment({...a,authorize:async()=>++calls<12}),/ENROLLMENT_PROOF_DENIED/);
 const method=f.finality.verifyFinalizedHeader;f.finality.verifyFinalizedHeader=async()=>true;
 await assert.rejects(f.verifier.verifyRecoveryDeviceEnrollment(a),/ENROLLMENT_PROOF_DENIED/);f.finality.verifyFinalizedHeader=method;
});
