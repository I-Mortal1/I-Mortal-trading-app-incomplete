// Pending protected-host selection. The caller must authenticate each evidence
// envelope and supply a fresh operation ID for each protected operation.
import {createHash} from 'node:crypto';
import {digest} from './I_Mortal-public-canonical.mjs';
import {exactWireHex,snapshotWireRecord,snapshotWireTuple,wireQuantity} from './I_Mortal-evm-history-wire.mjs';
import {verifyZksyncV3CodeEvidence} from './I_Mortal-zksync-v3-code-evidence.mjs';
import {decodeZksyncV3Quote} from './I_Mortal-zksync-v3-quote-wire.mjs';

const planSha256='1e781b2872957ba62263a490b0cd8525a90520cf39560bc69e6ae4632f591f2d';
const error='ZKSYNC_V3_DEPLOYMENT_EVIDENCE_REQUIRED';
const anchorError='ZKSYNC_V3_ANCHOR_EVIDENCE_REQUIRED';
const quoteError='ZKSYNC_V3_QUOTE_CORROBORATION_REQUIRED';
const witnessFields=['chainId','operationId','reviewedBlockHash','finalizedBlockHash','finalizedBlockNumber','requestDigest'];

function requireConsistentFinalizedHeads(heads){
 for(const [index,head] of heads.entries()){
  for(const other of heads.slice(0,index)){
   if((head.finalizedBlockNumber===other.finalizedBlockNumber)!==
      (head.finalizedBlockHash===other.finalizedBlockHash))throw Error(quoteError);
  }
 }
}

function requireFinalizedProgress(before,after){
 if(after.height<before.height||(after.height===before.height)!==(after.hash===before.hash))
  throw Error(anchorError);
}

function readPlan(planText,operationId,invalid){
 if(typeof operationId!=='string'||/^[0-9a-f]{64}$/.exec(operationId)?.[0]!==operationId||
    /^0{64}$/.test(operationId)||typeof planText!=='string'||planText.length>32768||
    createHash('sha256').update(planText,'utf8').digest('hex')!==planSha256)throw Error(invalid);
 return JSON.parse(planText);
}

function prepareRequests(reads,chainId,blockHash,operationId,protocol){
 return Object.freeze(reads.map(({method,params},index)=>{
  for(const param of params){if(param&&typeof param==='object')Object.freeze(param);}
  const request=Object.freeze({jsonrpc:'2.0',id:operationId+'.'+index,method,params:Object.freeze(params)});
  const requestDigest=digest({protocol,chainId,blockHash,request});
  return Object.freeze({chainId,blockHash,requestDigest,request});
 }));
}

function matchReplies(replies,requests,invalid){
 return snapshotWireTuple(replies,requests.length).map((reply,index)=>{
  const expected=requests[index];
  const envelope=snapshotWireRecord(reply,['chainId','blockHash','requestDigest','response']);
  const {jsonrpc,id,result}=snapshotWireRecord(envelope.response,['jsonrpc','id','result']);
  if(envelope.chainId!==expected.chainId||envelope.blockHash!==expected.blockHash||
     envelope.requestDigest!==expected.requestDigest||jsonrpc!=='2.0'||id!==expected.request.id)throw Error(invalid);
  return result;
 });
}

export function prepareZksyncV3DeploymentEvidence(planText,operationId){
 const {chain_id:chainId,block_hash:blockHash,deployment_reads:reads}=readPlan(planText,operationId,error);
 const requests=prepareRequests(reads,chainId,blockHash,operationId,'imortal-zksync-v3-deployment-read-v1');
 function verify(authenticatedReplies){
  try{
   const results=new Map(matchReplies(authenticatedReplies,requests,error).map((result,index)=>[reads[index].id,result]));
   for(const read of reads){
    const result=results.get(read.id);
    if(read.method==='eth_getCode')verifyZksyncV3CodeEvidence(read.expect,result,results.get(read.id+'-storage'));
    else if(exactWireHex(result,/^0x[0-9a-f]{64}$/i)!==read.expect)throw Error(error);
   }
   return Object.freeze({chainId,blockHash,deploymentReadsMatched:true,executionAuthorized:false});
  }catch{
   throw Error(error);
  }
 }
 return Object.freeze({requests,verify});
}

// The protected caller projects the two header fields from authenticated RPC
// replies and separately verifies ancestry before supplying each witness.
export function prepareZksyncV3AnchorEvidence(planText,operationId){
 const {chain_id:chainId,block_number:blockNumber,block_hash:blockHash,anchor_checks:checks}=
  readPlan(planText,operationId,anchorError);
 const protocol='imortal-zksync-v3-anchor-read-v1';
 const beforeRequests=prepareRequests(checks,chainId,blockHash,operationId+'.before',protocol);
 const afterRequests=prepareRequests(checks,chainId,blockHash,operationId+'.after',protocol);

 function readPhase(replies,requests){
  const [chain,reviewed,head]=matchReplies(replies,requests,anchorError);
  const reviewedHeader=snapshotWireRecord(reviewed,['number','hash']);
  const finalizedHeader=snapshotWireRecord(head,['number','hash']);
  const height=wireQuantity(finalizedHeader.number);
  const hash=exactWireHex(finalizedHeader.hash,/^0x[0-9a-f]{64}$/);
  if(chain!==checks[0].expect||reviewedHeader.number!==checks[1].expect.number||reviewedHeader.hash!==blockHash||
     height<BigInt(blockNumber)||height>BigInt(Number.MAX_SAFE_INTEGER)||hash==='0x'+'0'.repeat(64)||
     (height===BigInt(blockNumber))!==(hash===blockHash))throw Error(anchorError);
  return {height,hash,number:finalizedHeader.number};
 }

 function inspectPhase(replies,requests,otherFinalizedHead){
  try{
   const head=readPhase(replies,requests);
   if(otherFinalizedHead!==null){
    const other=snapshotWireRecord(otherFinalizedHead,['number','hash']);
    requireConsistentFinalizedHeads([head,other].map(({number,hash})=>({
     finalizedBlockNumber:number,finalizedBlockHash:hash,
    })));
   }
   return Object.freeze({
    finalizedHead:Object.freeze({number:head.number,hash:head.hash}),
    verifyWitness:witness=>requirePhaseWitness(head,witness,requests),
   });
  }catch{throw Error(anchorError);}
 }

 function requirePhaseWitness(head,witness,requests){
  const binding=snapshotWireRecord(witness,witnessFields);
  if(binding.chainId!==chainId||binding.operationId!==operationId||binding.reviewedBlockHash!==blockHash||
     binding.finalizedBlockHash!==head.hash||binding.finalizedBlockNumber!==head.number||
     binding.requestDigest!==requests[2].requestDigest)throw Error(anchorError);
 }

 function verifyPhase(replies,witness,requests){
  const head=readPhase(replies,requests);
  requirePhaseWitness(head,witness,requests);
  return head;
 }

 function bindBefore(beforeReplies,beforeWitness){
  try{
   const before=verifyPhase(beforeReplies,beforeWitness,beforeRequests);
   return (afterReplies,afterWitness)=>{
    try{
     const after=verifyPhase(afterReplies,afterWitness,afterRequests);
     requireFinalizedProgress(before,after);
     return Object.freeze({chainId,blockHash,anchorBindingsMatched:true,executionAuthorized:false});
    }catch{throw Error(anchorError);}
   };
  }catch{
   throw Error(anchorError);
  }
 }
 function verify(beforeReplies,beforeWitness,afterReplies,afterWitness){
  return bindBefore(beforeReplies,beforeWitness)(afterReplies,afterWitness);
 }
 return Object.freeze({beforeRequests,afterRequests,
  inspectBefore:(replies,other=null)=>inspectPhase(replies,beforeRequests,other),
  inspectAfter:(replies,other=null)=>inspectPhase(replies,afterRequests,other),bindBefore,verify});
}

// Review-only composition. The protected caller must authenticate peer and
// witness envelopes, prove independent enrolment and live deployment semantics,
// and own the operation lifecycle and replay controls.
export function prepareZksyncV3QuoteCorroboration(planText,operationId,approvedPeerIds){
 try{
  const {chain_id:chainId,block_hash:blockHash,quote_after_deployment_checks:quote}=
   readPlan(planText,operationId,quoteError);
  const peerIds=snapshotWireTuple(approvedPeerIds,2);
  if(peerIds[0]===peerIds[1]||peerIds.some(peer=>typeof peer!=='string'||
     /^[0-9a-f]{64}$/.exec(peer)?.[0]!==peer||/^0{64}$/.test(peer)))throw Error(quoteError);
  const peers=peerIds.map(peerId=>{
   const peerOperation=digest({protocol:'imortal-zksync-v3-quote-peer-v1',operationId,peerId});
   return {peerId,peerOperation,anchors:prepareZksyncV3AnchorEvidence(planText,peerOperation),
    deployment:prepareZksyncV3DeploymentEvidence(planText,peerOperation)};
  });
  const tagged=(reads)=>Object.freeze(peers.map((peer,index)=>Object.freeze({peerId:peer.peerId,reads:reads(index)})));
  const beforeReads=tagged(index=>peers[index].anchors.beforeRequests);

  function bindBefore(beforeEvidence){
   try{
    const verifyAfter=snapshotWireTuple(beforeEvidence,2).map((value,index)=>{
     const {peerId,beforeReplies,beforeWitness}=snapshotWireRecord(value,['peerId','beforeReplies','beforeWitness']);
     const peer=peers[index];
     if(peerId!==peer.peerId)throw Error(quoteError);
     const head=snapshotWireRecord(beforeWitness,witnessFields);
     return {head,verify:peer.anchors.bindBefore(beforeReplies,head)};
    });
    requireConsistentFinalizedHeads(verifyAfter.map(({head})=>head));
    return Object.freeze({deploymentReads:tagged(index=>peers[index].deployment.requests),
     prepareQuotes:deploymentEvidence=>prepareQuotes(verifyAfter,deploymentEvidence)});
   }catch{throw Error(quoteError);}
  }

  function prepareQuotes(verifyAfter,deploymentEvidence){
   try{
    snapshotWireTuple(deploymentEvidence,2).forEach((value,index)=>{
     const {peerId,deploymentReplies}=snapshotWireRecord(value,['peerId','deploymentReplies']);
     const peer=peers[index];
     if(peerId!==peer.peerId)throw Error(quoteError);
     peer.deployment.verify(deploymentReplies);
    });
    const requests=peers.map(({peerOperation})=>prepareRequests([quote],chainId,blockHash,
     peerOperation+'.quote','imortal-zksync-v3-quote-read-v1'));
    return Object.freeze({quoteReads:tagged(index=>requests[index]),
     bindQuotes:quoteEvidence=>bindQuotes(verifyAfter,requests,quoteEvidence)});
   }catch{throw Error(quoteError);}
  }

  function bindQuotes(verifyAfter,requests,quoteEvidence){
   try{
    const results=snapshotWireTuple(quoteEvidence,2).map((value,index)=>{
     const {peerId,reply}=snapshotWireRecord(value,['peerId','reply']);
     if(peerId!==peers[index].peerId)throw Error(quoteError);
     const [result]=matchReplies([reply],requests[index],quoteError);
     return exactWireHex(result,/^0x[0-9a-f]{256}$/i);
    });
    if(results[0]!==results[1])throw Error(quoteError);
    const decoded=decodeZksyncV3Quote(results[0]);
    if(decoded.amountOut!==quote.expected_historical_amount_out_units)throw Error(quoteError);
    const beforeHeads=verifyAfter.map(({head})=>head);
    return Object.freeze({afterReads:tagged(index=>peers[index].anchors.afterRequests),
     inspectAfter:(index,replies,other)=>{
      const inspected=peers[index].anchors.inspectAfter(replies,other);
      const {number,hash}=inspected.finalizedHead;
      const before=beforeHeads[index];
      requireFinalizedProgress({height:wireQuantity(before.finalizedBlockNumber),hash:before.finalizedBlockHash},
       {height:wireQuantity(number),hash});
      requireConsistentFinalizedHeads([...beforeHeads,{finalizedBlockNumber:number,finalizedBlockHash:hash}]);
      return inspected;
     },
     complete:afterEvidence=>complete(verifyAfter,decoded,afterEvidence)});
   }catch{throw Error(quoteError);}
  }

  function complete(verifyAfter,decoded,afterEvidence){
   try{
    const afterHeads=snapshotWireTuple(afterEvidence,2).map((value,index)=>{
     const {peerId,afterReplies,afterWitness}=snapshotWireRecord(value,['peerId','afterReplies','afterWitness']);
     if(peerId!==peers[index].peerId)throw Error(quoteError);
     const head=snapshotWireRecord(afterWitness,witnessFields);
     verifyAfter[index].verify(afterReplies,head);
     return head;
    });
    requireConsistentFinalizedHeads([...verifyAfter.map(({head})=>head),...afterHeads]);
    return Object.freeze({chainId,blockHash,...decoded});
   }catch{throw Error(quoteError);}
  }
  return Object.freeze({beforeReads,
   inspectBefore:(index,replies,other)=>peers[index].anchors.inspectBefore(replies,other),bindBefore});
 }catch{throw Error(quoteError);}
}
