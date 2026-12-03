// Verify witness attestations inside an admitted host. The enrolled witness
// service owns proof verification, and the authority owns time and revocation.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {snapshotWireRecord,snapshotWireTuple,wireQuantity} from './I_Mortal-evm-history-wire.mjs';
import {canonical,digest} from './I_Mortal-public-canonical.mjs';
import {pinGateway} from './pinned-gateway.mjs';

const error='SIGNED_ZKSYNC_FINALITY_WITNESS_REQUIRED';
const domain='imortal-zksync-v3-finality-witness-attestation-v2';
const replyProtocol='imortal-zksync-v3-finality-witness-reply-v1';
const exact=(value,pattern)=>typeof value==='string'&&pattern.exec(value)?.[0]===value;
const hash=value=>exact(value,/^[0-9a-f]{64}$/)&&!/^0{64}$/.test(value);
const blockHash=value=>typeof value==='string'&&value.startsWith('0x')&&hash(value.slice(2));
const witnessFields=['chainId','operationId','reviewedBlockHash','finalizedBlockHash','finalizedBlockNumber','requestDigest'];

function readHead(value){
 const head=snapshotWireRecord(value,['number','hash']);
 if(wireQuantity(head.number)>BigInt(Number.MAX_SAFE_INTEGER)||!blockHash(head.hash))throw Error(error);
 return Object.freeze(head);
}

function readQuery(value){
 const query=snapshotWireRecord(value,['protocol','scope','peerId','anchorRequest',
  'finalizedHead','previousFinalizedHead','otherPeerFinalizedHead']);
 const scope=snapshotWireRecord(query.scope,['operationId','peerIds','planSha256','claimId']);
 const peers=snapshotWireTuple(scope.peerIds,2);
 const anchor=snapshotWireRecord(query.anchorRequest,['chainId','blockHash','requestDigest','request']);
 const request=snapshotWireRecord(anchor.request,['jsonrpc','id','method','params']);
 const [tag,full]=snapshotWireTuple(request.params,2);
 if(query.protocol!=='imortal-zksync-v3-finality-witness-v1'||!peers.every(hash)||
    peers[0]===peers[1]||!peers.includes(query.peerId)||!hash(scope.operationId)||
    !hash(scope.planSha256)||!hash(scope.claimId)||anchor.chainId!==324||!blockHash(anchor.blockHash)||
    !hash(anchor.requestDigest)||request.jsonrpc!=='2.0'||request.method!=='eth_getBlockByNumber'||
    !exact(request.id,/^[0-9a-f]{64}\.(?:before|after)\.2$/)||tag!=='finalized'||full!==false)
  throw Error(error);
 const [operationId,phase]=request.id.split('.');
 const peerOperation=digest({protocol:'imortal-zksync-v3-quote-peer-v1',operationId:scope.operationId,peerId:query.peerId});
 if(operationId!==peerOperation||(query.previousFinalizedHead===null)!==(phase==='before')||
    (query.otherPeerFinalizedHead===null)!==(query.peerId===peers[0]))throw Error(error);
 anchor.request=Object.freeze({...request,params:Object.freeze([tag,full])});
 if(anchor.requestDigest!==digest({protocol:'imortal-zksync-v3-anchor-read-v1',
  chainId:anchor.chainId,blockHash:anchor.blockHash,request:anchor.request}))throw Error(error);
 return Object.freeze({...query,scope:Object.freeze({...scope,peerIds:Object.freeze(peers)}),
  anchorRequest:Object.freeze(anchor),finalizedHead:readHead(query.finalizedHead),
  previousFinalizedHead:query.previousFinalizedHead===null?null:readHead(query.previousFinalizedHead),
  otherPeerFinalizedHead:query.otherPeerFinalizedHead===null?null:readHead(query.otherPeerFinalizedHead)});
}

export class ZksyncV3SignedFinalityWitness{
 #key;#enrollment;#transport;#authority;#verified=new WeakMap();

 constructor(profile,transport,authority){
  try{
   const {publicKeyHex,keyFingerprint,witnessId,enrollmentRevision,planSha256}=snapshotWireRecord(profile,
    ['publicKeyHex','keyFingerprint','witnessId','enrollmentRevision','planSha256']);
   if(![publicKeyHex,keyFingerprint,witnessId,planSha256].every(hash)||
      !Number.isSafeInteger(enrollmentRevision)||enrollmentRevision<1||transport===authority)throw Error(error);
   const der=Buffer.from('302a300506032b6570032100'+publicKeyHex,'hex');
   this.#key=createPublicKey({key:der,format:'der',type:'spki'});
   if(this.#key.type!=='public'||this.#key.asymmetricKeyType!=='ed25519'||
      !this.#key.export({format:'der',type:'spki'}).equals(der))throw Error(error);
   if(createHash('sha256').update(der).digest('hex')!==keyFingerprint)throw Error(error);
   this.#enrollment=Object.freeze({keyFingerprint,witnessId,enrollmentRevision,planSha256});
   this.#transport=pinGateway(transport,['readSignedFinalityWitness'],error);
   this.#authority=pinGateway(authority,['readTrustedTime','isWitnessKeyCurrent'],error);
  }catch{throw Error(error);}
 }

 static isVerifier(value){
  return value!==null&&typeof value==='object'&&#key in value&&
   Object.getPrototypeOf(value)===ZksyncV3SignedFinalityWitness.prototype&&
   !Object.hasOwn(value,'readFinalityWitness')&&!Object.hasOwn(value,'assertWitnessesCurrent')&&
   Object.getOwnPropertyDescriptor(ZksyncV3SignedFinalityWitness.prototype,'readFinalityWitness')?.value===verifyWitness&&
   Object.getOwnPropertyDescriptor(ZksyncV3SignedFinalityWitness.prototype,'assertWitnessesCurrent')?.value===verifyCurrentness;
 }

 async readFinalityWitness(input){
  const operation=new I_MortalBoundedOperation();
  try{
   const query=readQuery(input);
   if(query.scope.planSha256!==this.#enrollment.planSha256||query.scope.peerIds.includes(this.#enrollment.witnessId))
    throw Error(error);
   const invoke=async(port,name,...args)=>(await operation.wait(()=>port.invoke(name,...args))).value;
   const readTime=async()=>{
    const now=await invoke(this.#authority,'readTrustedTime');
    if(!Number.isSafeInteger(now)||now<0)throw Error(error);
    return now;
   };
   const startedAt=await readTime();
   const wire=snapshotWireRecord(await invoke(this.#transport,'readSignedFinalityWitness',query),
    ['reply','issuedAt','expiresAt','signature']);
   const {issuedAt,expiresAt,signature}=wire;
   if(!Number.isSafeInteger(issuedAt)||issuedAt<startedAt||!Number.isSafeInteger(expiresAt)||
      expiresAt<=issuedAt||expiresAt-issuedAt>15000||!exact(signature,/^[0-9a-f]{128}$/))throw Error(error);
   const reply=snapshotWireRecord(wire.reply,['protocol','requestDigest','claimId','peerId','ancestryVerified','witness']);
   const witness=snapshotWireRecord(reply.witness,witnessFields);
   const {scope,peerId,anchorRequest,finalizedHead}=query;
   if(reply.protocol!==replyProtocol||reply.requestDigest!==digest(query)||reply.claimId!==scope.claimId||
      reply.peerId!==peerId||reply.ancestryVerified!==true||witness.chainId!==anchorRequest.chainId||
      witness.operationId!==anchorRequest.request.id.split('.')[0]||witness.reviewedBlockHash!==anchorRequest.blockHash||
      witness.finalizedBlockHash!==finalizedHead.hash||witness.finalizedBlockNumber!==finalizedHead.number||
      witness.requestDigest!==anchorRequest.requestDigest)throw Error(error);
   const projection=Object.freeze({...reply,witness:Object.freeze(witness)});
   const statement=Object.freeze({domain,enrollment:this.#enrollment,issuedAt,expiresAt,reply:projection});
   const inWindow=async()=>{
    const now=await readTime();
    if(now<issuedAt||now>=expiresAt)throw Error(error);
    return now;
   };
   const before=await inWindow();
   if(!verify(null,Buffer.from(canonical(statement),'ascii'),this.#key,Buffer.from(signature,'hex')))throw Error(error);
   if(await invoke(this.#authority,'isWitnessKeyCurrent',statement)!==true)throw Error(error);
   const checkedAt=await inWindow();
   if(checkedAt<before)throw Error(error);
   this.#authority.current();
   this.#transport.current();
   operation.assertCurrent();
   this.#verified.set(projection,{statement,checkedAt});
   return projection;
  }catch{throw Error(error);}
  finally{operation.retire();}
 }

 async assertWitnessesCurrent(replies){
  const operation=new I_MortalBoundedOperation();
  try{
   const issued=snapshotWireTuple(replies,4);
   const records=issued.map(reply=>this.#verified.get(reply));
   if(records.some(record=>!record)||
      new Set(records.map(({statement})=>statement.reply.requestDigest)).size!==4||
      new Set(records.map(({statement})=>statement.reply.claimId)).size!==1)throw Error(error);
   const invoke=async(name,...args)=>(await operation.wait(()=>this.#authority.invoke(name,...args))).value;
   const inWindow=async()=>{
    const now=await invoke('readTrustedTime');
    if(!Number.isSafeInteger(now)||records.some(({statement,checkedAt})=>
     now<checkedAt||now>=statement.expiresAt))throw Error(error);
    return now;
   };
   const before=await inWindow();
   for(const {statement} of records){
    if(await invoke('isWitnessKeyCurrent',statement)!==true)throw Error(error);
   }
   const checkedAt=await inWindow();
   if(checkedAt<before)throw Error(error);
   this.#authority.current();
   this.#transport.current();
   operation.assertCurrent();
   for(const record of records)record.checkedAt=checkedAt;
   return true;
  }catch{throw Error(error);}
  finally{operation.retire();}
 }
}
const verifyWitness=ZksyncV3SignedFinalityWitness.prototype.readFinalityWitness;
const verifyCurrentness=ZksyncV3SignedFinalityWitness.prototype.assertWitnessesCurrent;
