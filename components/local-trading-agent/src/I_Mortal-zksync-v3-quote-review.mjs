// Pending protected-host selection. Ports must already be independently
// admitted by the host. This coordinator cannot authenticate or enroll them.
import {createHash} from 'node:crypto';
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {snapshotWireRecord,snapshotWireTuple} from './I_Mortal-evm-history-wire.mjs';
import {prepareZksyncV3QuoteCorroboration} from './I_Mortal-zksync-v3-deployment-evidence.mjs';
import {digest} from './I_Mortal-public-canonical.mjs';
import {ZksyncV3SignedFinalityWitness} from './I_Mortal-zksync-v3-signed-finality-witness.mjs';
import {pinGateway} from './pinned-gateway.mjs';

const error='ZKSYNC_V3_PROTECTED_REVIEW_REQUIRED';
const envelopeFields=['chainId','blockHash','requestDigest','response'];
const witnessFields=['chainId','operationId','reviewedBlockHash','finalizedBlockHash','finalizedBlockNumber','requestDigest'];
const claimFields=['operationId','peerIds','planSha256','claimId'];
const batchRequestProtocol='imortal-zksync-v3-review-batch-v1';
const batchReplyProtocol='imortal-zksync-v3-review-batch-reply-v1';
const witnessRequestProtocol='imortal-zksync-v3-finality-witness-v1';
const witnessReplyProtocol='imortal-zksync-v3-finality-witness-reply-v1';

function captureReplies(value,reads){
 return snapshotWireTuple(value,reads.length).map((reply,index)=>{
  const envelope=snapshotWireRecord(reply,envelopeFields);
  const response=snapshotWireRecord(envelope.response,['jsonrpc','id','result']);
  if(reads[index].request.method==='eth_getBlockByNumber'){
   response.result=snapshotWireRecord(response.result,['number','hash']);
   if(typeof response.result.number!=='string'||typeof response.result.hash!=='string')throw Error(error);
  }else if(typeof response.result!=='string')throw Error(error);
  return {...envelope,response};
 });
}

export class ZksyncV3QuoteReview{
 #authority;#witness;#peers;

 constructor(authority,witness,peerPorts){
  try{
   const peers=snapshotWireTuple(peerPorts,2);
   if(new Set([authority,witness,...peers]).size!==4||!ZksyncV3SignedFinalityWitness.isVerifier(witness))
    throw Error(error);
   // The admitted authority must atomically consume the durable authorization
   // before returning its exact claim. A lost acknowledgement must burn it.
   this.#authority=pinGateway(authority,['consumeReview','isReviewCurrent','retireReview','completeReview'],error);
   this.#witness=pinGateway(witness,['readFinalityWitness','assertWitnessesCurrent'],error);
   this.#peers=peers.map(peer=>pinGateway(peer,['readReviewBatch'],error));
  }catch{throw Error(error);}
 }

 async review(planText,input){
  const operation=new I_MortalBoundedOperation();
  let pendingClaim=null;
  const retire=async budget=>{
   const claim=pendingClaim;
   pendingClaim=null;
   const {value}=await budget.wait(()=>this.#authority.invoke('retireReview',claim));
   if(value!==true)throw Error(error);
  };
  try{
   const {operationId,peerIds}=snapshotWireRecord(input,['operationId','peerIds']);
   const approvedPeers=Object.freeze(snapshotWireTuple(peerIds,2));
   const review=prepareZksyncV3QuoteCorroboration(planText,operationId,approvedPeers);
   const scope=Object.freeze({operationId,peerIds:approvedPeers,
    planSha256:createHash('sha256').update(planText,'utf8').digest('hex')});
   const invoke=async(port,name,query)=>(await operation.wait(()=>port.invoke(name,query))).value;
   const checkPorts=()=>{
    this.#witness.current();
    this.#peers.forEach(peer=>peer.current());
    operation.assertCurrent();
   };
   checkPorts();
   const claimed=snapshotWireRecord(await invoke(this.#authority,'consumeReview',scope),claimFields);
   const claimedPeers=snapshotWireTuple(claimed.peerIds,2);
   if(claimed.operationId!==scope.operationId||claimed.planSha256!==scope.planSha256||
      claimedPeers.some((peer,index)=>peer!==approvedPeers[index])||typeof claimed.claimId!=='string'||
      /^[0-9a-f]{64}$/.exec(claimed.claimId)?.[0]!==claimed.claimId||/^0{64}$/.test(claimed.claimId))throw Error(error);
   const claim=Object.freeze({...scope,claimId:claimed.claimId});
   pendingClaim=claim;
   const verifiedWitnesses=[];
   const current=async()=>{
    if(await invoke(this.#authority,'isReviewCurrent',claim)!==true)throw Error(error);
    checkPorts();
   };
   const read=async(requests,index)=>{
    await current();
    const query=Object.freeze({protocol:batchRequestProtocol,scope:claim,...requests});
    const requestDigest=digest(query);
    const envelope=snapshotWireRecord(await invoke(this.#peers[index],'readReviewBatch',query),
     ['protocol','requestDigest','replies']);
    if(envelope.protocol!==batchReplyProtocol||envelope.requestDigest!==requestDigest)throw Error(error);
    return captureReplies(envelope.replies,requests.reads);
   };
   const anchors=async(requests,index,inspect,previousFinalizedHead,otherFinalizedHead)=>{
    const replies=await read(requests,index);
    const {finalizedHead,verifyWitness}=inspect(index,replies,otherFinalizedHead);
    await current();
    const query=Object.freeze({protocol:witnessRequestProtocol,scope:claim,peerId:requests.peerId,
     anchorRequest:requests.reads[2],finalizedHead,previousFinalizedHead,
     otherPeerFinalizedHead:otherFinalizedHead});
    const requestDigest=digest(query);
    const verified=await invoke(this.#witness,'readFinalityWitness',query);
    const envelope=snapshotWireRecord(verified,
     ['protocol','requestDigest','claimId','peerId','ancestryVerified','witness']);
    if(envelope.protocol!==witnessReplyProtocol||envelope.requestDigest!==requestDigest||
       envelope.claimId!==claim.claimId||envelope.peerId!==requests.peerId||
       envelope.ancestryVerified!==true)throw Error(error);
    const witness=snapshotWireRecord(envelope.witness,witnessFields);
    verifyWitness(witness);
    verifiedWitnesses.push(verified);
    return {replies,witness,finalizedHead};
   };

   const before=[];
   const startingHeads=[];
   for(const [index,requests] of review.beforeReads.entries()){
    const {replies,witness,finalizedHead}=await anchors(
     requests,index,review.inspectBefore,null,startingHeads[0]??null);
    before.push({peerId:requests.peerId,beforeReplies:replies,beforeWitness:witness});
    startingHeads.push(finalizedHead);
   }
   const deployment=review.bindBefore(before);
   const deployed=[];
   for(const [index,requests] of deployment.deploymentReads.entries()){
    deployed.push({peerId:requests.peerId,deploymentReplies:await read(requests,index)});
   }
   const quote=deployment.prepareQuotes(deployed);
   const quoted=[];
   for(const [index,requests] of quote.quoteReads.entries()){
    const [reply]=await read(requests,index);
    quoted.push({peerId:requests.peerId,reply});
   }
   const final=quote.bindQuotes(quoted);
   const after=[];
   let otherFinalizedHead=null;
   for(const [index,requests] of final.afterReads.entries()){
    const {replies,witness,finalizedHead}=await anchors(
     requests,index,final.inspectAfter,startingHeads[index],otherFinalizedHead);
    after.push({peerId:requests.peerId,afterReplies:replies,afterWitness:witness});
    otherFinalizedHead=finalizedHead;
   }
   const result=final.complete(after);
   await current();
   const witnesses=Object.freeze(verifiedWitnesses);
   if(await invoke(this.#witness,'assertWitnessesCurrent',witnesses)!==true)throw Error(error);
   const completion=Object.freeze({...claim,resultDigest:digest(result)});
   if(await invoke(this.#authority,'completeReview',completion)!==true)throw Error(error);
   pendingClaim=null;
   if(await invoke(this.#witness,'assertWitnessesCurrent',witnesses)!==true)throw Error(error);
   checkPorts();
   return result;
  }catch{throw Error(error);}
  finally{
   operation.retire();
   if(pendingClaim!==null){
    const cleanup=new I_MortalBoundedOperation();
    try{await retire(cleanup);}catch{/* Unacknowledged retirement cannot release a result. */}
    finally{cleanup.retire();}
   }
  }
 }
}
