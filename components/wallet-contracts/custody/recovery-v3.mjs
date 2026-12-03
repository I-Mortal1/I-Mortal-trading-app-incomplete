// Public-only native signing intent. SHA-256(exact signingBytes) is signed by
// the hardware API; never personal_sign, JSON signing or a private-key argument.
import {TypedDataEncoder,getAddress} from 'ethers';
const base=['chain_id','wallet','recovery_nonce','deadline'];
const request=[...base,'owner_epoch','policy_digest','guardian_x','guardian_y','new_owner_x','new_owner_y','new_approval_x','new_approval_y'];
const final=[...base,'recovery_id'];
const enrollment=['chain_id','wallet','owner_nonce','deadline','owner_epoch','guardian_x','guardian_y'];
const uint=v=>{if(typeof v!=='string'||!/^(0|[1-9][0-9]{0,77})$/.test(v)||BigInt(v)>=2n**256n)throw Error('INVALID_RECOVERY_NUMBER');return v;};
const hex=v=>{if(typeof v!=='string'||!/^0x[0-9a-f]{64}$/.test(v))throw Error('INVALID_RECOVERY_PUBLIC_DIGEST');return v;};
function prepare(p,fields,name,shape,value,nonceField='recovery_nonce'){
 if(!p||Object.getPrototypeOf(p)!==Object.prototype||Object.keys(p).sort().join(',')!==[...fields].sort().join(','))throw Error('INVALID_RECOVERY_FIELDS');
 for(const field of fields)if(!Object.hasOwn(Object.getOwnPropertyDescriptor(p,field),'value'))throw Error('INVALID_RECOVERY_FIELDS');
 if(uint(p.chain_id)==='0'||uint(p.deadline)==='0')throw Error('INVALID_RECOVERY_NUMBER');uint(p[nonceField]);
 const wallet=getAddress(p.wallet);if(/^0x0{40}$/i.test(wallet))throw Error('INVALID_RECOVERY_WALLET');
 const domain={name:'I-Mortal Recoverable Device Wallet',version:'3',chainId:p.chain_id,verifyingContract:wallet};
 const types={[name]:shape.split(',').map(field=>{const[name,type]=field.split(':');return{name,type};})};
 const data=value();
 return {domain,types,value:data,signingBytes:TypedDataEncoder.hash(domain,types,data),
         hardwareAlgorithm:'ECDSA-P256-SHA256-P1363',walletRecoveryActivated:false};
}
export function buildRecoveryRequestV3(p){
 return prepare(p,request,'RequestRecovery','guardianX:bytes32,guardianY:bytes32,newOwnerX:bytes32,newOwnerY:bytes32,newApprovalX:bytes32,newApprovalY:bytes32,epoch:uint256,nonce:uint256,deadline:uint256,policyDigest:bytes32',()=>{
  if(uint(p.owner_epoch)==='0'||/^0x0{64}$/.test(hex(p.policy_digest)))throw Error('INVALID_RECOVERY_POLICY');
  const value={guardianX:hex(p.guardian_x),guardianY:hex(p.guardian_y),newOwnerX:hex(p.new_owner_x),newOwnerY:hex(p.new_owner_y),
    newApprovalX:hex(p.new_approval_x),newApprovalY:hex(p.new_approval_y),epoch:p.owner_epoch,nonce:p.recovery_nonce,deadline:p.deadline,policyDigest:p.policy_digest};
  const ids=[value.guardianX+value.guardianY,value.newOwnerX+value.newOwnerY,value.newApprovalX+value.newApprovalY];
  if(new Set(ids).size!==3)throw Error('SEPARATE_RECOVERY_KEYS_REQUIRED');
  return value;
 });
}
export function buildRecoveryFinalizeV3(p){
 return prepare(p,final,'FinalizeRecovery','recoveryId:bytes32,nonce:uint256,deadline:uint256',()=>{
  if(/^0x0{64}$/.test(hex(p.recovery_id)))throw Error('PENDING_RECOVERY_REQUIRED');
  return {recoveryId:p.recovery_id,nonce:p.recovery_nonce,deadline:p.deadline};
 });
}

// Called during approved Add Device onboarding, not an automatic permission grant.
// The CURRENT owner's hardware signs these bytes. The linked device's fresh
// possession proof and finality/TEE/account binding are verified independently.
export function buildRecoveryDeviceEnrollmentV3(p){
 return prepare(p,enrollment,'RecoveryDevice','x:bytes32,y:bytes32,enabled:bool,epoch:uint256,nonce:uint256,deadline:uint256',()=>{
  if(uint(p.owner_epoch)==='0')throw Error('INVALID_RECOVERY_POLICY');
  const x=hex(p.guardian_x),y=hex(p.guardian_y);
  if(x==='0x'+'0'.repeat(64)&&y===x)throw Error('RECOVERY_GUARDIAN_REQUIRED');
  return {x,y,enabled:true,epoch:p.owner_epoch,nonce:p.owner_nonce,deadline:p.deadline};
 },'owner_nonce');
}
