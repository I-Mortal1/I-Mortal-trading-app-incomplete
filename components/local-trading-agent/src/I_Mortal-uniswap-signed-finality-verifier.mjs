import {createHash,createPublicKey,verify} from 'node:crypto';
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {snapshotWireRecord} from './I_Mortal-evm-history-wire.mjs';
import {canonical,digest} from './I_Mortal-public-canonical.mjs';
import {pinGateway} from './pinned-gateway.mjs';

const denial='UNISWAP_SIGNED_FINALITY_REQUIRED';
const protocol='imortal-uniswap-v3-quote-finality-v1';
const domain='imortal-uniswap-v3-quote-finality-attestation-v1';
const exact=(value,pattern)=>typeof value==='string'&&pattern.exec(value)?.[0]===value;
const hash=value=>exact(value,/^[0-9a-f]{64}$/)&&!/^0{64}$/.test(value);
const validChain=value=>Number.isSafeInteger(value)&&value>0&&value!==324;

// The admitted host supplies independent transport and enrollment authority.
// This verifier has no signing capability and does not select a trust anchor.
export class UniswapSignedFinalityVerifier{
 #key;#enrollment;#transport;#authority;#verified=new WeakMap();

 constructor(profile,transport,authority){
  try{
   const {chainId,witnessId,enrollmentRevision,publicKeyHex,keyFingerprint}=snapshotWireRecord(profile,
    ['chainId','witnessId','enrollmentRevision','publicKeyHex','keyFingerprint']);
   if(!validChain(chainId)||![witnessId,publicKeyHex,keyFingerprint].every(hash)||
      !Number.isSafeInteger(enrollmentRevision)||enrollmentRevision<1||transport===authority)throw Error(denial);
   const der=Buffer.from('302a300506032b6570032100'+publicKeyHex,'hex');
   this.#key=createPublicKey({key:der,format:'der',type:'spki'});
   if(this.#key.type!=='public'||this.#key.asymmetricKeyType!=='ed25519'||
      !this.#key.export({format:'der',type:'spki'}).equals(der)||
      createHash('sha256').update(der).digest('hex')!==keyFingerprint)throw Error(denial);
   this.#enrollment=Object.freeze({chainId,witnessId,enrollmentRevision,keyFingerprint});
   this.#transport=pinGateway(transport,['readSignedFinality'],denial);
   this.#authority=pinGateway(authority,['readTrustedTime','isWitnessKeyCurrent'],denial);
  }catch{throw Error(denial);}
 }

 static isVerifier(value){
  return value!==null&&typeof value==='object'&&#key in value&&
   Object.getPrototypeOf(value)===UniswapSignedFinalityVerifier.prototype&&
   !Object.hasOwn(value,'verifyFinalizedBlock')&&!Object.hasOwn(value,'areFinalityChecksCurrent')&&
   Object.getOwnPropertyDescriptor(UniswapSignedFinalityVerifier.prototype,'verifyFinalizedBlock')?.value===verifyFinality&&
   Object.getOwnPropertyDescriptor(UniswapSignedFinalityVerifier.prototype,'areFinalityChecksCurrent')?.value===verifyCurrentness;
 }

 async verifyFinalizedBlock(input){
  const operation=new I_MortalBoundedOperation();
  try{
   const query=Object.freeze(snapshotWireRecord(input,
    ['protocol','chainId','operationId','requestDigest','phase','blockNumber','blockHash']));
   if(query.protocol!==protocol||query.chainId!==this.#enrollment.chainId||
      !exact(query.operationId,/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/)||
      !hash(query.requestDigest)||!['before','after'].includes(query.phase)||
      !exact(query.blockNumber,/^0x(?:0|[1-9a-f][0-9a-f]{0,15})$/)||
      !exact(query.blockHash,/^0x[0-9a-f]{64}$/)||!hash(query.blockHash.slice(2)))return false;
   const invoke=async(port,name,...args)=>(await operation.wait(()=>port.invoke(name,...args))).value;
   const readTime=async()=>{
    const now=await invoke(this.#authority,'readTrustedTime');
    if(!Number.isSafeInteger(now)||now<0)throw Error(denial);
    return now;
   };
   const startedAt=await readTime();
   const {queryDigest,issuedAt,expiresAt,finalized,signature}=snapshotWireRecord(
    await invoke(this.#transport,'readSignedFinality',query),
    ['queryDigest','issuedAt','expiresAt','finalized','signature']);
   if(queryDigest!==digest(query)||finalized!==true||!Number.isSafeInteger(issuedAt)||issuedAt<startedAt||
      !Number.isSafeInteger(expiresAt)||expiresAt<=issuedAt||expiresAt-issuedAt>15000||
      !exact(signature,/^[0-9a-f]{128}$/))return false;
   const before=await readTime();
   if(before<issuedAt||before>=expiresAt)return false;
   const statement=Object.freeze({domain,enrollment:this.#enrollment,queryDigest,issuedAt,expiresAt,finalized});
   if(!verify(null,Buffer.from(canonical(statement),'ascii'),this.#key,Buffer.from(signature,'hex')))return false;
   if(await invoke(this.#authority,'isWitnessKeyCurrent',statement)!==true)return false;
   const after=await readTime();
   if(after<before||after>=expiresAt)return false;
   this.#authority.current();
   this.#transport.current();
   operation.assertCurrent();
   this.#verified.set(input,{query,statement,checkedAt:after});
   return true;
  }catch{return false;}
  finally{operation.retire();}
 }

 async areFinalityChecksCurrent(before,after){
  const operation=new I_MortalBoundedOperation();
  try{
   const initial=this.#verified.get(before),final=this.#verified.get(after);
   if(!initial||!final||initial.query.phase!=='before'||final.query.phase!=='after'||
      !['operationId','chainId','requestDigest','blockNumber','blockHash'].every(
       field=>initial.query[field]===final.query[field]))return false;
   // Consume the retained pair even when a late authority check fails.
   this.#verified.delete(before);
   this.#verified.delete(after);
   const invoke=async(name,...args)=>(await operation.wait(()=>this.#authority.invoke(name,...args))).value;
   const earliestExpiry=Math.min(initial.statement.expiresAt,final.statement.expiresAt);
   const latestCheck=Math.max(initial.checkedAt,final.checkedAt);
   const startedAt=await invoke('readTrustedTime');
   if(!Number.isSafeInteger(startedAt)||startedAt<latestCheck||startedAt>=earliestExpiry)return false;
   for(const {statement} of [initial,final]){
    if(await invoke('isWitnessKeyCurrent',statement)!==true)return false;
   }
   const now=await invoke('readTrustedTime');
   if(!Number.isSafeInteger(now)||now<startedAt||now>=earliestExpiry)return false;
   this.#authority.current();
   this.#transport.current();
   operation.assertCurrent();
   return true;
  }catch{return false;}
  finally{operation.retire();}
 }
}
const verifyFinality=UniswapSignedFinalityVerifier.prototype.verifyFinalizedBlock;
const verifyCurrentness=UniswapSignedFinalityVerifier.prototype.areFinalityChecksCurrent;
