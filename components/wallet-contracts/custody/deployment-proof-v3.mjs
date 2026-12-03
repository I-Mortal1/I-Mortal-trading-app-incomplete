// Public-only CREATE2 planning and state/transaction/receipt proof verification.
// A real independent finalized-header verifier and protected TEE authorize hook
// are mandatory. This module never signs, broadcasts, creates or exports keys.
import {createHash,createPublicKey} from 'node:crypto';
import {AbiCoder,Interface,Transaction,TypedDataEncoder,concat,decodeRlp,encodeRlp,
 getBytes,getCreate2Address,getCreateAddress,hexlify,keccak256,toBeHex,toUtf8Bytes,zeroPadValue} from 'ethers';
import {verifyMerkleProof} from '@ethereumjs/mpt';
const names={wallet:'RecoverableDeviceWalletV3',factory:'TeeWalletFactoryV3',gateway:'TeeExecutionGatewayV2'};
const domainNames={wallet:['I-Mortal Recoverable Device Wallet','3'],gateway:['I-Mortal TEE Execution','2']};
const bindingFields=['account_ref','device_ref','registration_ref','profile_digest','chain_id','network_set','owner_spki','approval_spki','owner_fingerprint','approval_fingerprint','salt'];
function exact(o,fields){if(!o||Object.getPrototypeOf(o)!==Object.prototype||Object.keys(o).length!==fields.length||fields.some(k=>!Object.hasOwn(o,k)))throw Error('INVALID_PUBLIC_DEPLOYMENT_FIELDS');}
function canonical(o){if(o===null)return 'null';if(Array.isArray(o))return '['+o.map(canonical).join(',')+']';
 if(typeof o==='object'&&Object.getPrototypeOf(o)===Object.prototype)return '{'+Object.keys(o).sort().map(k=>JSON.stringify(k)+':'+canonical(o[k])).join(',')+'}';
 if(typeof o==='string'&&/^[\x00-\x7f]*$/.test(o)||typeof o==='boolean'||typeof o==='number'&&Number.isSafeInteger(o))return JSON.stringify(o);
 throw Error('INVALID_PUBLIC_DEPLOYMENT_VALUE');}
// Bound untrusted JSON before serialization; reject accessors and cyclic/deep input.
function snapshot(value,maxBytes=524288){
 let remaining=maxBytes,nodes=0;const active=new Set();
 function visit(v,depth){
  if(depth>32||++nodes>16384)throw Error('BOUNDED_PUBLIC_INPUT_REQUIRED');
  if(v===null||typeof v==='boolean'||typeof v==='number'&&Number.isSafeInteger(v)){remaining-=16;if(remaining<0)throw Error();return v;}
  if(typeof v==='string'){if(v.length>remaining||!/^[\x00-\x7f]*$/.test(v))throw Error();remaining-=JSON.stringify(v).length;if(remaining<0)throw Error();return v;}
  if(!v||typeof v!=='object'||active.has(v)||(!Array.isArray(v)&&Object.getPrototypeOf(v)!==Object.prototype))throw Error();
  active.add(v);remaining-=2;const out=Array.isArray(v)?[]:{};
  if(Array.isArray(v)&&v.length>16384)throw Error();
  for(const name of Object.keys(v)){
   const d=Object.getOwnPropertyDescriptor(v,name);if(!d||!Object.hasOwn(d,'value')||name==='__proto__')throw Error();
   remaining-=name.length+4;if(remaining<0)throw Error();out[name]=visit(d.value,depth+1);
  }
  active.delete(v);return out;
 }
 return visit(value,0);
}
export {snapshot as snapshotPublicDeploymentInput};
export const publicDeploymentDigest=o=>createHash('sha256').update(canonical(o)).digest('hex');
function hash(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))throw Error('PUBLIC_DIGEST_REQUIRED');return v;}
function data(v,max=524288){if(typeof v!=='string'||!/^0x(?:[0-9a-f]{2})*$/.test(v)||v.length>max*2+2)throw Error('CANONICAL_PUBLIC_HEX_REQUIRED');return v;}
function addr(v){if(typeof v!=='string'||!/^0x[0-9a-f]{40}$/.test(v)||v==='0x'+'0'.repeat(40))throw Error('PUBLIC_ADDRESS_REQUIRED');return v;}
function integer(v,min=0){if(!Number.isSafeInteger(v)||v<min)throw Error('INVALID_PUBLIC_INTEGER');return v;}
function word(v){return zeroPadValue(typeof v==='string'&&v.startsWith('0x')?v:toBeHex(v),32).toLowerCase();}
function rlp(value,max=4096){data(value,max);const decoded=decodeRlp(value);if(encodeRlp(decoded)!==value)throw Error('NONCANONICAL_RLP');return decoded;}
function numberRlp(value){data(value,32);if(value!=='0x'&&(value.length>4&&value.startsWith('0x00')||value==='0x00'))throw Error('NONCANONICAL_RLP_INTEGER');return value==='0x'?0n:BigInt(value);}
function key(spki,fingerprint){
 if(typeof spki!=='string'||spki.length>256)throw Error('PUBLIC_P256_KEY_REQUIRED');
 const raw=Buffer.from(spki,'base64');if(raw.toString('base64')!==spki||createHash('sha256').update(raw).digest('hex')!==hash(fingerprint))throw Error('PUBLIC_KEY_FINGERPRINT_MISMATCH');
 const k=createPublicKey({key:raw,format:'der',type:'spki'});
 if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1'||!k.export({format:'der',type:'spki'}).equals(raw))throw Error('PUBLIC_P256_KEY_REQUIRED');
 const j=k.export({format:'jwk'});return [hexlify(Buffer.from(j.x,'base64url')),hexlify(Buffer.from(j.y,'base64url'))];
}
function shortString(value){const bytes=toUtf8Bytes(value);return bytes.length>31?word(255):hexlify(Uint8Array.from([...bytes,...new Uint8Array(31-bytes.length),bytes.length]));}
function domainValues(role,address,chain){const [name,version]=domainNames[role];return {_cachedDomainSeparator:TypedDataEncoder.hashDomain({name,version,chainId:chain,verifyingContract:address}),
 _cachedChainId:word(chain),_cachedThis:word(address),_hashedName:keccak256(toUtf8Bytes(name)),_hashedVersion:keccak256(toUtf8Bytes(version)),_name:shortString(name),_version:shortString(version)};}
function render(artifact,values){
 data(artifact.runtimeTemplate,24576);const bytes=getBytes(artifact.runtimeTemplate),used=new Set();
 for(const [name,locations] of Object.entries(artifact.immutableSlots)){
  if(!Object.hasOwn(values,name)||!Array.isArray(locations)||!locations.length)throw Error('UNAPPROVED_IMMUTABLE_FIELD');
  for(const p of locations){exact(p,['start','length']);integer(p.start);if(p.length!==32||p.start+32>bytes.length)throw Error('INVALID_IMMUTABLE_LAYOUT');
   for(let i=p.start;i<p.start+32;i++){if(used.has(i)||bytes[i]!==0)throw Error('INVALID_IMMUTABLE_LAYOUT');used.add(i);}
   bytes.set(getBytes(word(values[name])),p.start);
  }
 }
 return hexlify(bytes);
}
function storageField(artifact,label){const items=artifact.storageLayout.storage.filter(s=>s.label===label);if(items.length!==1)throw Error('UNAPPROVED_STORAGE_LAYOUT');
 const item=items[0],type=artifact.storageLayout.types[item.type];
 if(!/^(0|[1-9][0-9]*)$/.test(item.slot)||!Number.isSafeInteger(item.offset)||item.offset<0||!type)throw Error('UNAPPROVED_STORAGE_LAYOUT');
 return {...item,type,bytes:Number(type.numberOfBytes)};}
function checksForWallet(artifact,keys){
 const fields={ownerX:keys[0],ownerY:keys[1],approvalX:keys[2],approvalY:keys[3],deviceNonce:0,ownerNonce:0,frozen:0,sessionEpoch:0,ownerEpoch:1,recoveryNonce:0,recoveryDeviceCount:0};
 return Object.entries(fields).map(([label,value])=>{const f=storageField(artifact,label);
  if(!integer(f.bytes,1)||f.bytes>32||f.offset+f.bytes>32||f.type.encoding!=='inplace')throw Error('UNAPPROVED_STORAGE_LAYOUT');
  return {slot:word(BigInt(f.slot)),offset:f.offset,bytes:f.bytes,value:BigInt(value)};
 });
}
function mappingSlot(artifact,label,address){const f=storageField(artifact,label);if(f.offset!==0||f.type.encoding!=='mapping'||!f.type.label.startsWith('mapping(address =>'))throw Error('UNAPPROVED_MAPPING_LAYOUT');return keccak256(AbiCoder.defaultAbiCoder().encode(['address','uint256'],[address,f.slot]));}
async function prove(root,key,nodes,hashKeys,authorize){
 if(!Array.isArray(nodes)||nodes.length>64)throw Error('BOUNDED_MERKLE_PROOF_REQUIRED');
 const proof=nodes.map(n=>getBytes(data(n,8192)));await authorize();
 const value=await verifyMerkleProof(getBytes(key),proof,{root:getBytes(root),useKeyHashing:hashKeys});await authorize();return value===null?null:hexlify(value);
}

export function createV3DeploymentProofVerifier({release,configuration,finality}){
 if(typeof finality?.verifyFinalizedHeader!=='function')throw Error('INDEPENDENT_FINALITY_VERIFIER_REQUIRED');
 const pinnedFinality=finality.verifyFinalizedHeader;
 release=JSON.parse(canonical(release));configuration=JSON.parse(canonical(configuration));
 exact(release,['protocol','contracts']);if(release.protocol!=='imortal-device-wallet-release-v3')throw Error('APPROVED_V3_RELEASE_REQUIRED');
 exact(release.contracts,Object.values(names));
 const c=configuration;exact(c,['chain_id','network_set','genesis_hash','factory_address','developer_address','tee_signer_address','recovery_policy_digest','recovery_delay','recovery_window']);
 integer(c.chain_id,1);if(!['mainnet','testnet'].includes(c.network_set))throw Error('INVALID_NETWORK_SET');
 for(const field of ['factory_address','developer_address','tee_signer_address'])addr(c[field]);hash(c.genesis_hash);hash(c.recovery_policy_digest);if(c.genesis_hash==='0'.repeat(64)||c.recovery_policy_digest==='0'.repeat(64))throw Error('PUBLIC_TRUST_PROFILE_REQUIRED');
 for(const field of ['recovery_delay','recovery_window'])if(!Number.isInteger(c[field])||c[field]<86400||c[field]>604800)throw Error('INVALID_RECOVERY_POLICY');
 const gateway=getCreateAddress({from:c.factory_address,nonce:1}).toLowerCase();
 const common={recoveryPolicyDigest:'0x'+c.recovery_policy_digest,recoveryDelay:word(c.recovery_delay),recoveryWindow:word(c.recovery_window)};
 const factory=release.contracts[names.factory],wallet=release.contracts[names.wallet],gate=release.contracts[names.gateway];
 const factoryCode=render(factory,{...common,developer:c.developer_address,gateway});
 const gatewayCode=render(gate,{...domainValues('gateway',gateway,c.chain_id),factory:c.factory_address,teeSigner:c.tee_signer_address,policyDigest:'0x'+c.recovery_policy_digest});
 const releaseDigest=publicDeploymentDigest({protocol:'imortal-device-wallet-deployment-v3',release,configuration:c});
 const profile=Object.freeze({chain_id:c.chain_id,network_set:c.network_set,factory_address:c.factory_address,
  factory_code_hash:keccak256(factoryCode).slice(2),wallet_release_digest:releaseDigest,recovery_policy_digest:c.recovery_policy_digest});
 const iface=new Interface(factory.abi),walletInterface=new Interface(wallet.abi);
 function requestsFor(binding,plan){
  const points=[...key(binding.owner_spki,binding.owner_fingerprint),...key(binding.approval_spki,binding.approval_fingerprint)];
  const walletCode=render(wallet,{...common,...domainValues('wallet',plan.wallet_address,c.chain_id),executionGateway:gateway});
  return new Map([[c.factory_address,{code:factoryCode,checks:[]}],[gateway,{code:gatewayCode,checks:[
    {slot:mappingSlot(gate,'wallets',plan.wallet_address),offset:0,bytes:1,value:1n},
    {slot:mappingSlot(gate,'nonces',plan.wallet_address),offset:0,bytes:32,value:0n}]}],
    [plan.wallet_address,{code:walletCode,checks:checksForWallet(wallet,points)}]]);
 }
 async function verifyAccounts(header,accounts,requests,authorize){
  if(!Array.isArray(accounts)||accounts.length!==requests.size)throw Error();
   for(const account of accounts){
    exact(account,['address','code','account_proof','storage_proof']);const request=requests.get(addr(account.address));
    if(!request||data(account.code,24576)!==request.code)throw Error();requests.delete(account.address);
    const encodedAccount=await prove(header[3],account.address,account.account_proof,true,authorize);if(encodedAccount===null)throw Error();
    const proven=rlp(encodedAccount,256);if(!Array.isArray(proven)||proven.length!==4||proven[2].length!==66||proven[3]!==keccak256(account.code))throw Error();
    const slots=[...new Set(request.checks.map(q=>q.slot))];if(!Array.isArray(account.storage_proof)||account.storage_proof.length!==slots.length)throw Error();
    const values=new Map();
    for(const item of account.storage_proof){exact(item,['slot','proof']);if(!slots.includes(item.slot)||values.has(item.slot))throw Error();
     const encodedValue=await prove(proven[2],item.slot,item.proof,true,authorize);
     const value=encodedValue===null?0n:numberRlp(rlp(encodedValue,64));values.set(item.slot,value);
    }
    for(const check of request.checks){const actual=(values.get(check.slot)>>BigInt(check.offset*8))&((1n<<BigInt(check.bytes*8))-1n);if(actual!==check.value)throw Error();}
   }
  if(requests.size!==0)throw Error();
 }
 function prepare(binding){
  binding=snapshot(binding,8192);exact(binding,bindingFields);
  for(const field of ['account_ref','device_ref','registration_ref','profile_digest','owner_fingerprint','approval_fingerprint','salt'])hash(binding[field]);
  if(binding.profile_digest!==publicDeploymentDigest(profile)||binding.chain_id!==c.chain_id||binding.network_set!==c.network_set||binding.owner_fingerprint===binding.approval_fingerprint||
   binding.salt!==publicDeploymentDigest({protocol:'imortal-device-wallet-salt-v1',account_ref:binding.account_ref,network_set:binding.network_set}))throw Error('APPROVED_BINDING_REQUIRED');
  const points=[...key(binding.owner_spki,binding.owner_fingerprint),...key(binding.approval_spki,binding.approval_fingerprint)];
  const salt='0x'+binding.salt;
  const init=concat([data(wallet.creationCode,49152),walletInterface.encodeDeploy([...points,gateway,'0x'+c.recovery_policy_digest,c.recovery_delay,c.recovery_window])]);
  const address=getCreate2Address(c.factory_address,salt,keccak256(init)).toLowerCase();
  const plan={protocol:'imortal-device-wallet-public-plan-v3',binding_digest:publicDeploymentDigest(binding),chain_id:c.chain_id,
   factory_address:c.factory_address,wallet_address:address,create_calldata:iface.encodeFunctionData('create',[salt,...points]),
   from:c.developer_address,value:'0',deployment_confirmed:false,can_transact:false};
  plan.proof_requests=[...requestsFor(binding,plan)].map(([address,request])=>({address,storage_slots:[...new Set(request.checks.map(c=>c.slot))]}));
  return Object.freeze(plan);
 }
 async function verifyPublicDeployment({binding,expectedProfile,evidence,proofBundle,authorize}){
  try{
   if(typeof authorize!=='function')throw Error();
   binding=snapshot(binding,8192);expectedProfile=snapshot(expectedProfile,8192);evidence=snapshot(evidence,8192);
   const bundle=snapshot(proofBundle);
   const nativeAuthorize=authorize;authorize=async()=>{if(await nativeAuthorize()!==true)throw Error();return true;};await authorize();
   if(publicDeploymentDigest(expectedProfile)!==publicDeploymentDigest(profile))throw Error();
   const plan=prepare(binding);evidence=JSON.parse(canonical(evidence));exact(evidence,['wallet_address','transaction_hash','block_hash','block_number']);
   addr(evidence.wallet_address);hash(evidence.transaction_hash);hash(evidence.block_hash);integer(evidence.block_number,1);
   if(evidence.wallet_address!==plan.wallet_address)throw Error();
   exact(bundle,['header_rlp','transaction','receipt','accounts']);
   const header=rlp(bundle.header_rlp,4096);
   if(!Array.isArray(header)||header.length<15||header.length>32||keccak256(bundle.header_rlp)!=='0x'+evidence.block_hash||
    numberRlp(header[8])!==BigInt(evidence.block_number)||[3,4,5].some(i=>typeof header[i]!=='string'||header[i].length!==66))throw Error();
   async function current(){await authorize();if(finality.verifyFinalizedHeader!==pinnedFinality)throw Error();if(await pinnedFinality.call(finality,{chain_id:c.chain_id,genesis_hash:c.genesis_hash,
    header_rlp:bundle.header_rlp,block_hash:evidence.block_hash,block_number:evidence.block_number,authorize})!==true)throw Error();await authorize();}
   await current();
   exact(bundle.transaction,['raw','index','proof']);exact(bundle.receipt,['raw','proof']);integer(bundle.transaction.index);
   const raw=data(bundle.transaction.raw,4096),transaction=Transaction.from(raw);
   if(transaction.type!==2||transaction.serialized!==raw||transaction.hash!=='0x'+evidence.transaction_hash||
    transaction.chainId!==BigInt(c.chain_id)||transaction.from?.toLowerCase()!==c.developer_address||transaction.to?.toLowerCase()!==c.factory_address||
    transaction.value!==0n||transaction.data!==plan.create_calldata)throw Error();
   const index=encodeRlp(bundle.transaction.index===0?'0x':toBeHex(bundle.transaction.index));
   if(await prove(header[4],index,bundle.transaction.proof,false,authorize)!==raw)throw Error();
   const receiptRaw=data(bundle.receipt.raw,8192);if(!receiptRaw.startsWith('0x02'))throw Error();
   const receipt=rlp('0x'+receiptRaw.slice(4),8192);
   if(!Array.isArray(receipt)||receipt.length!==4||receipt[0]!=='0x01'||typeof receipt[2]!=='string'||receipt[2].length!==514||!Array.isArray(receipt[3]))throw Error();
   if(await prove(header[5],index,bundle.receipt.proof,false,authorize)!==receiptRaw)throw Error();
   let found=0;
   for(const log of receipt[3]){
    if(!Array.isArray(log)||log.length!==3||!Array.isArray(log[1]))throw Error();
    if(log[0]===c.factory_address&&log[1][0]===iface.getEvent('WalletCreated').topicHash){
     const parsed=iface.parseLog({topics:log[1],data:log[2]});
     if(parsed.args.wallet.toLowerCase()!==plan.wallet_address||parsed.args.salt!=='0x'+binding.salt)throw Error();found++;
    }
   }
   if(found!==1||!Array.isArray(bundle.accounts)||bundle.accounts.length!==3)throw Error();
   const requests=requestsFor(binding,plan);
   await verifyAccounts(header,bundle.accounts,requests,authorize);
   if(requests.size!==0)throw Error();await current();
   return Object.freeze({verified:true,binding_digest:plan.binding_digest,wallet_address:plan.wallet_address,
    block_hash:evidence.block_hash,block_number:evidence.block_number,can_transact:false});
  }catch{throw Error('DEVICE_WALLET_DEPLOYMENT_PROOF_DENIED');}
 }

 // First guardian onboarding only. Later epochs/rotations need their own approved
 // state policy. Finality must independently enforce freshness, not just inclusion.
 function recoveryRequests(binding,guardian){
  exact(guardian,['device_ref','spki','fingerprint']);hash(guardian.device_ref);
  if(guardian.device_ref===binding.device_ref||[binding.owner_fingerprint,binding.approval_fingerprint].includes(guardian.fingerprint))throw Error();
  const points=key(guardian.spki,guardian.fingerprint),plan=prepare(binding),requests=requestsFor(binding,plan);
  const checks=requests.get(plan.wallet_address).checks;
  for(const label of ['ownerNonce','recoveryDeviceCount']){
   const f=storageField(wallet,label),check=checks.find(q=>q.slot===word(BigInt(f.slot))&&q.offset===f.offset);
   if(!check)throw Error();check.value=1n;
  }
  requests.get(gateway).checks.find(q=>q.bytes===32).value=1n;
  const id=keccak256(AbiCoder.defaultAbiCoder().encode(['bytes32','bytes32'],points));
  for(const [label,value] of [['recoveryDeviceEpoch',1n],['recoveryDeviceRevoked',0n]]){
   const f=storageField(wallet,label);
   if(f.offset!==0||f.type.encoding!=='mapping'||!f.type.label.startsWith('mapping(bytes32 =>'))throw Error();
   checks.push({slot:keccak256(AbiCoder.defaultAbiCoder().encode(['bytes32','uint256'],[id,f.slot])),offset:0,bytes:32,value});
  }
  return {plan,requests,id};
 }
 function prepareRecoveryDeviceEnrollment(binding,guardian){
  binding=snapshot(binding,8192);guardian=snapshot(guardian,8192);
  const {plan,requests,id}=recoveryRequests(binding,guardian);
  return Object.freeze({protocol:'imortal-first-recovery-device-state-v3',binding_digest:plan.binding_digest,
   guardian_digest:publicDeploymentDigest(guardian),guardian_id:id,wallet_address:plan.wallet_address,
   proof_requests:[...requests].map(([address,r])=>({address,storage_slots:[...new Set(r.checks.map(q=>q.slot))]})),
   recovery_activated:false,can_transact:false});
 }
 async function verifyRecoveryDeviceEnrollment({binding,guardian,expectedProfile,evidence,proofBundle,authorize}){
  try{
   binding=snapshot(binding,8192);guardian=snapshot(guardian,8192);expectedProfile=snapshot(expectedProfile,8192);
   evidence=snapshot(evidence,8192);const bundle=snapshot(proofBundle);
   const nativeAuthorize=authorize;if(typeof nativeAuthorize!=='function')throw Error();
   authorize=async()=>{if(await nativeAuthorize()!==true)throw Error();return true;};await authorize();
   if(publicDeploymentDigest(expectedProfile)!==publicDeploymentDigest(profile))throw Error();
   const {plan,requests,id}=recoveryRequests(binding,guardian);
   exact(evidence,['wallet_address','block_hash','block_number']);hash(evidence.block_hash);integer(evidence.block_number,1);
   if(evidence.wallet_address!==plan.wallet_address)throw Error();
   exact(bundle,['header_rlp','accounts']);const header=rlp(bundle.header_rlp,4096);
   if(!Array.isArray(header)||header.length<15||header.length>32||keccak256(bundle.header_rlp)!=='0x'+evidence.block_hash||
    numberRlp(header[8])!==BigInt(evidence.block_number)||typeof header[3]!=='string'||header[3].length!==66)throw Error();
   async function current(){await authorize();if(finality.verifyFinalizedHeader!==pinnedFinality)throw Error();
    if(await pinnedFinality.call(finality,{chain_id:c.chain_id,genesis_hash:c.genesis_hash,header_rlp:bundle.header_rlp,
     block_hash:evidence.block_hash,block_number:evidence.block_number,authorize})!==true)throw Error();await authorize();}
   await current();await verifyAccounts(header,bundle.accounts,requests,authorize);await current();
   return Object.freeze({verified:true,binding_digest:plan.binding_digest,guardian_digest:publicDeploymentDigest(guardian),guardian_id:id,
    wallet_address:plan.wallet_address,block_hash:evidence.block_hash,block_number:evidence.block_number,
    recovery_activated:false,can_transact:false});
  }catch{throw Error('RECOVERY_DEVICE_ENROLLMENT_PROOF_DENIED');}
 }
 return Object.freeze({profile,prepare,verifyPublicDeployment,prepareRecoveryDeviceEnrollment,verifyRecoveryDeviceEnrollment});
}
