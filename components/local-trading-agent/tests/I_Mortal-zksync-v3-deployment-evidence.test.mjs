import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {prepareZksyncV3AnchorEvidence,prepareZksyncV3DeploymentEvidence,
 prepareZksyncV3QuoteCorroboration} from '../src/I_Mortal-zksync-v3-deployment-evidence.mjs';
import {ZksyncV3QuoteReview} from '../src/I_Mortal-zksync-v3-quote-review.mjs';
import {ZksyncV3SignedFinalityWitness} from '../src/I_Mortal-zksync-v3-signed-finality-witness.mjs';
import {ZksyncV3ReviewAuthorityClient,ZksyncV3ReviewAuthorityWireTransport}
 from '../src/I_Mortal-zksync-v3-review-authority-client.mjs';
import {canonical,digest} from '../src/I_Mortal-public-canonical.mjs';

const artifacts=new URL('../../../artifacts/',import.meta.url);
const read=name=>readFileSync(new URL(name,artifacts),'utf8');
const planText=read('I_Mortal-zksync-v3-protected-rpc-plan-20261201.pending.json');
const plan=JSON.parse(planText);
const {contracts}=JSON.parse(read('I_Mortal-zksync-pinned-route-code-inputs-20261123.json'));
const operationId='1'.repeat(64);
const prepared=prepareZksyncV3DeploymentEvidence(planText,operationId);
const denied={message:'ZKSYNC_V3_DEPLOYMENT_EVIDENCE_REQUIRED'};

function replies(){
 return prepared.requests.map(({chainId,blockHash,requestDigest,request},index)=>{
  const {id,expect}=plan.deployment_reads[index];
  const result=request.method==='eth_getCode'?contracts[id.slice(0,-5)].bytecode:expect;
  return {chainId,blockHash,requestDigest,response:{jsonrpc:'2.0',id:request.id,result}};
 });
}

test('prepares 22 immutable block-pinned deployment reads with distinct request digests',()=>{
 assert.equal(prepared.requests.length,22);
 assert.equal(new Set(prepared.requests.map(read=>read.requestDigest)).size,22);
 assert.ok(Object.isFrozen(prepared.requests));
 for(const [index,{request}] of prepared.requests.entries()){
  assert.equal(request.method,plan.deployment_reads[index].method);
  assert.deepEqual(request.params,plan.deployment_reads[index].params);
  assert.equal(request.params.at(-1).requireCanonical,true);
  assert.ok(Object.isFrozen(request)&&Object.isFrozen(request.params)&&Object.isFrozen(request.params.at(-1)));
 }
});

test('verifies all retained fixture results without returning raw data or authority',()=>{
 const result=prepared.verify(replies());
 assert.deepEqual(result,{chainId:324,blockHash:plan.block_hash,deploymentReadsMatched:true,executionAuthorized:false});
 assert.ok(Object.isFrozen(result));
});

test('rejects altered plans and malformed operation IDs before preparing reads',()=>{
 for(const text of [planText+'\n',planText.replace('73062008','73062009'),{},'x'.repeat(32769)]){
  assert.throws(()=>prepareZksyncV3DeploymentEvidence(text,operationId),denied);
 }
 for(const id of ['0'.repeat(64),operationId+'\n','same',{}]){
  assert.throws(()=>prepareZksyncV3DeploymentEvidence(planText,id),denied);
 }
});

test('rejects missing, duplicate, reordered and prior-operation replies',()=>{
 const valid=replies();
 for(const batch of [valid.slice(1),[valid[1],...valid.slice(1)],[valid[1],valid[0],...valid.slice(2)]]){
  assert.throws(()=>prepared.verify(batch),denied);
 }
 const next=prepareZksyncV3DeploymentEvidence(planText,'2'.repeat(64));
 assert.throws(()=>next.verify(valid),denied);
});

test('rejects wrong chain, block, request digest, response ID, ABI word or code',()=>{
 for(const field of ['chainId','blockHash','requestDigest','responseId','responseVersion','code','abi']){
  const batch=replies();
  switch(field){
   case 'chainId': batch[0].chainId=1;break;
   case 'blockHash': batch[0].blockHash='0x'+'0'.repeat(64);break;
   case 'requestDigest': batch[0].requestDigest=batch[1].requestDigest;break;
   case 'responseId': batch[0].response.id=batch[1].response.id;break;
   case 'responseVersion': batch[0].response.jsonrpc='1.0';break;
   case 'code': batch[0].response.result=batch[2].response.result;break;
   case 'abi': batch.at(-1).response.result='0x'+'0'.repeat(64);break;
  }
  assert.throws(()=>prepared.verify(batch),denied,field);
 }
});

test('rejects accessor and proxy envelopes without invoking their hooks',()=>{
 let hooks=0;
 const batch=replies();
 const active={...batch[0],get response(){hooks++;return null;}};
 const proxy=new Proxy(batch[0],{ownKeys(){hooks++;return [];}});
 for(const envelope of [active,proxy]){
  assert.throws(()=>prepared.verify([envelope,...batch.slice(1)]),denied);
 }
 assert.equal(hooks,0);
});

const anchors=prepareZksyncV3AnchorEvidence(planText,operationId);
const anchorDenied={message:'ZKSYNC_V3_ANCHOR_EVIDENCE_REQUIRED'};
const mockHash=character=>'0x'+character.repeat(64);
function phase(requests,offset,hash){
 const number='0x'+(plan.block_number+offset).toString(16);
 const results=['0x144',plan.anchor_checks[1].expect,{number,hash}];
 const replies=requests.map(({chainId,blockHash,requestDigest,request},index)=>
  ({chainId,blockHash,requestDigest,response:{jsonrpc:'2.0',id:request.id,result:results[index]}}));
 const witness={chainId:324,operationId:requests[2].request.id.split('.')[0],reviewedBlockHash:plan.block_hash,finalizedBlockHash:hash,
  finalizedBlockNumber:number,requestDigest:requests[2].requestDigest};
 return [replies,witness];
}

test('prepares distinct immutable chain and block anchor requests for both phases',()=>{
 const all=[...anchors.beforeRequests,...anchors.afterRequests,...prepared.requests];
 assert.equal(new Set(all.map(({request})=>request.id)).size,28);
 assert.equal(new Set(all.map(({requestDigest})=>requestDigest)).size,28);
 for(const requests of [anchors.beforeRequests,anchors.afterRequests]){
  assert.ok(Object.isFrozen(requests));
  assert.deepEqual(requests.map(({request})=>[request.method,request.params]),
   plan.anchor_checks.map(({method,params})=>[method,params]));
 }
});

const historicalQuote=JSON.parse(read('I_Mortal-zksync-weth-usdc-quote-20261123.json'));
const peerIds=['3'.repeat(64),'4'.repeat(64)];
const quoteDenied={message:'ZKSYNC_V3_QUOTE_CORROBORATION_REQUIRED'};
const corroboration=prepareZksyncV3QuoteCorroboration(planText,operationId,peerIds);
function envelope({chainId,blockHash,requestDigest,request},result){
 return {chainId,blockHash,requestDigest,response:{jsonrpc:'2.0',id:request.id,result}};
}
function beforeEvidence(issuer=corroboration){
 return issuer.beforeReads.map(({peerId,reads})=>{
  const [beforeReplies,beforeWitness]=phase(reads,0,plan.block_hash);
  return {peerId,beforeReplies,beforeWitness};
 });
}
function deploymentEvidence(deploymentReads){
 return deploymentReads.map(({peerId,reads})=>{
  const deploymentReplies=reads.map((request,index)=>{
   const {id,expect,method}=plan.deployment_reads[index];
   return envelope(request,method==='eth_getCode'?contracts[id.slice(0,-5)].bytecode:expect);
  });
  return {peerId,deploymentReplies};
 });
}
function prepareFixtureQuotes(issuer=corroboration){
 const {deploymentReads,prepareQuotes}=issuer.bindBefore(beforeEvidence(issuer));
 return prepareQuotes(deploymentEvidence(deploymentReads));
}
function quoteEvidence(quoteReads,results=historicalQuote.quoteResponses){
 return quoteReads.map(({peerId,reads},index)=>({peerId,reply:envelope(reads[0],results[index])}));
}
function afterEvidence(afterReads){
 return afterReads.map(({peerId,reads})=>{
  const [afterReplies,afterWitness]=phase(reads,0,plan.block_hash);
  return {peerId,afterReplies,afterWitness};
 });
}

test('requires two distinct expected peers',()=>{
 for(const peers of [[],[peerIds[0],peerIds[0]],[peerIds[0],{}],[peerIds[0],'0'.repeat(64)]]){
  assert.throws(()=>prepareZksyncV3QuoteCorroboration(planText,operationId,peers),quoteDenied);
 }
});

test('exposes deployment reads only after both initial anchor checks pass',()=>{
 assert.deepEqual(Object.keys(corroboration),['beforeReads','inspectBefore','bindBefore']);
 for(const field of ['peerId','beforeWitness','beforeReplies']){
  const evidence=beforeEvidence();
  evidence[1][field]=evidence[0][field];
  assert.throws(()=>corroboration.bindBefore(evidence),quoteDenied);
 }
 const stage=corroboration.bindBefore(beforeEvidence());
 assert.deepEqual(Object.keys(stage),['deploymentReads','prepareQuotes']);
 assert.ok(Object.isFrozen(stage)&&Object.isFrozen(stage.deploymentReads));
 assert.deepEqual(stage.deploymentReads.map(({reads})=>reads.length),[22,22]);
});

test('requires both peers to match all deployment reads before preparing the quote',()=>{
 const {deploymentReads,prepareQuotes}=corroboration.bindBefore(beforeEvidence());
 const evidence=deploymentEvidence(deploymentReads);
 assert.throws(()=>prepareQuotes(beforeEvidence()),quoteDenied);
 assert.throws(()=>prepareQuotes([evidence[0],{...evidence[1],deploymentReplies:evidence[0].deploymentReplies}]),quoteDenied);
 evidence[1].deploymentReplies.at(-1).response.result='0x'+'0'.repeat(64);
 assert.throws(()=>prepareQuotes(evidence),quoteDenied);
});

test('conflicting initial finalized heads deny before exposing deployment reads',()=>{
 for(const heads of [[[1,mockHash('a')],[1,mockHash('b')]],[[1,mockHash('a')],[2,mockHash('a')]]]){
  const evidence=corroboration.beforeReads.map(({peerId,reads},index)=>{
   const [beforeReplies,beforeWitness]=phase(reads,...heads[index]);
   return {peerId,beforeReplies,beforeWitness};
  });
  assert.throws(()=>corroboration.bindBefore(evidence),quoteDenied);
 }
});

test('conflicting finalized heads across peers and phases deny quote release',()=>{
 const before=corroboration.beforeReads.map(({peerId,reads},index)=>{
  const [beforeReplies,beforeWitness]=phase(reads,index+1,mockHash(index===0?'a':'b'));
  return {peerId,beforeReplies,beforeWitness};
 });
 const stage=corroboration.bindBefore(before);
 const quote=stage.prepareQuotes(deploymentEvidence(stage.deploymentReads));
 const {afterReads,complete}=quote.bindQuotes(quoteEvidence(quote.quoteReads));
 const check=heads=>complete(afterReads.map(({peerId,reads},index)=>{
  const [afterReplies,afterWitness]=phase(reads,...heads[index]);
  return {peerId,afterReplies,afterWitness};
 }));
 assert.throws(()=>check([[2,mockHash('c')],[3,mockHash('d')]]),quoteDenied);
 assert.throws(()=>check([[3,mockHash('c')],[3,mockHash('d')]]),quoteDenied);
 assert.equal(check([[2,mockHash('b')],[3,mockHash('d')]]).executionAuthorized,false);
});

test('corroborates the historical quote at the exact pinned call and releases an indicative amount after both post-checks',()=>{
 const {quoteReads,bindQuotes}=prepareFixtureQuotes();
 const ids=new Set();
 for(const {reads} of quoteReads){
  const [{request}]=reads;
  assert.equal(request.method,plan.quote_after_deployment_checks.method);
  assert.deepEqual(request.params,plan.quote_after_deployment_checks.params);
  assert.ok(Object.isFrozen(request)&&Object.isFrozen(request.params[0]));
  ids.add(request.id);
 }
 assert.equal(ids.size,2);
 const {afterReads,complete}=bindQuotes(quoteEvidence(quoteReads));
 const result=complete(afterEvidence(afterReads));
 assert.deepEqual(result,{chainId:324,blockHash:plan.block_hash,amountOut:'15153889',indicativeOnly:true,executionAuthorized:false});
 assert.ok(Object.isFrozen(result));
});

test('rejects quote disagreement, altered known output and possible partial fills',()=>{
 const {quoteReads,bindQuotes}=prepareFixtureQuotes();
 const valid=historicalQuote.quoteResponses[0];
 const change=(offset,value)=>valid.slice(0,offset)+value.toString(16).padStart(64,'0')+valid.slice(offset+64);
 for(const results of [[valid,change(194,1n)],Array(2).fill(change(2,1n)),Array(2).fill(change(66,4295128740n)),
  [valid,valid+'\n']]){
  assert.throws(()=>bindQuotes(quoteEvidence(quoteReads,results)),quoteDenied);
 }
});

test('rejects duplicate, substituted and prior-operation quote observations',()=>{
 const {quoteReads,bindQuotes}=prepareFixtureQuotes();
 const valid=quoteEvidence(quoteReads);
 assert.throws(()=>bindQuotes([valid[0],valid[0]]),quoteDenied);
 assert.throws(()=>bindQuotes([valid[0],{...valid[1],reply:valid[0].reply}]),quoteDenied);
 const next=prepareZksyncV3QuoteCorroboration(planText,'2'.repeat(64),peerIds);
 assert.throws(()=>prepareFixtureQuotes(next).bindQuotes(valid),quoteDenied);
});

test('requires valid final anchors from both peers after corroboration',()=>{
 const {quoteReads,bindQuotes}=prepareFixtureQuotes();
 const {afterReads,complete}=bindQuotes(quoteEvidence(quoteReads));
 const evidence=afterEvidence(afterReads);
 assert.throws(()=>complete(evidence.slice(0,1)),quoteDenied);
 assert.throws(()=>complete([evidence[0],evidence[0]]),quoteDenied);
 evidence[1].afterWitness.reviewedBlockHash=mockHash('f');
 assert.throws(()=>complete(evidence),quoteDenied);
});

const reviewDenied={message:'ZKSYNC_V3_PROTECTED_REVIEW_REQUIRED'};
function reviewFixture(anchorHead=()=>[0,plan.block_hash]){
 const events=[];
 const spent=new Set();
 const retired=new Set();
 const completed=new Map();
 const witnessState={now:100,checks:0,isCurrent:()=>true};
 const claimId='5'.repeat(64);
 const admission={active:true,consumeReview(scope){
  assert.deepEqual(scope,{operationId,peerIds,
   planSha256:'1e781b2872957ba62263a490b0cd8525a90520cf39560bc69e6ae4632f591f2d'});
  if(!this.active||spent.has(scope.operationId))return null;
  spent.add(scope.operationId);
  return {...scope,claimId};
 },isReviewCurrent(claim){
  assert.equal(claim.claimId,claimId);
  assert.ok(Object.isFrozen(claim)&&Object.isFrozen(claim.peerIds));
  return this.active&&spent.has(claim.operationId)&&!retired.has(claim.operationId)&&!completed.has(claim.operationId);
 },retireReview(claim){
  assert.equal(claim.claimId,claimId);
  assert.equal(claim.operationId,operationId);
  if(!spent.has(claim.operationId)||retired.has(claim.operationId)||completed.has(claim.operationId))return false;
  retired.add(claim.operationId);
  return this.active;
 },completeReview(completion){
  if(!this.isReviewCurrent(completion))return false;
  assert.match(completion.resultDigest,/^[0-9a-f]{64}$/);
  completed.set(completion.operationId,completion.resultDigest);
  return true;
 }};
 const expectedHead=(stage,index)=>{
  const [offset,hash]=anchorHead(stage,index);
  return {number:'0x'+(plan.block_number+offset).toString(16),hash};
 };
 const finality={readFinalityWitness(query){
  const {protocol,scope,peerId,anchorRequest,finalizedHead,previousFinalizedHead,otherPeerFinalizedHead}=query;
  const {request,requestDigest}=anchorRequest;
  const [id,stage]=request.id.split('.');
  const index=peerIds.indexOf(peerId);
  events.push('witness:'+stage+':'+index);
  assert.equal(protocol,'imortal-zksync-v3-finality-witness-v1');
  assert.equal(scope.claimId,claimId);
  assert.ok(Object.isFrozen(finalizedHead));
  assert.deepEqual(finalizedHead,expectedHead(stage,index));
  assert.deepEqual(previousFinalizedHead,stage==='before'?null:expectedHead('before',index));
  assert.deepEqual(otherPeerFinalizedHead,index===0?null:expectedHead(stage,0));
  return {protocol:'imortal-zksync-v3-finality-witness-reply-v1',requestDigest:digest(query),
   claimId,peerId,ancestryVerified:true,witness:{chainId:324,operationId:id,reviewedBlockHash:plan.block_hash,
   finalizedBlockHash:finalizedHead.hash,finalizedBlockNumber:finalizedHead.number,requestDigest}};
 }};
 const ports=peerIds.map((expected,index)=>({readReviewBatch(query){
  const {protocol,scope,peerId,reads}=query;
  assert.equal(protocol,'imortal-zksync-v3-review-batch-v1');
  assert.equal(scope.claimId,claimId);
  assert.equal(peerId,expected);
  const stage=reads.length===22?'deployment':reads.length===1?'quote':reads[0].request.id.split('.')[1];
  events.push(stage+':'+index);
  const replies=stage==='deployment'?deploymentEvidence([{peerId,reads}])[0].deploymentReplies:
   stage==='quote'?[envelope(reads[0],historicalQuote.quoteResponses[index])]:phase(reads,...anchorHead(stage,index))[0];
  return {protocol:'imortal-zksync-v3-review-batch-reply-v1',requestDigest:digest(query),replies};
 }}));
 const witness=()=>{
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const key=publicKey.export({format:'der',type:'spki'});
  const keyFingerprint=createHash('sha256').update(key).digest('hex');
  const enrollment={keyFingerprint,witnessId:'7'.repeat(64),enrollmentRevision:1,
   planSha256:createHash('sha256').update(planText,'utf8').digest('hex')};
  const transport={readSignedFinalityWitness(query){
   const reply=finality.readFinalityWitness(query),issuedAt=100;
   const expiresAt=query.previousFinalizedHead===null&&query.otherPeerFinalizedHead===null?105:110;
   const statement={domain:'imortal-zksync-v3-finality-witness-attestation-v2',
    enrollment,issuedAt,expiresAt,reply};
   return {reply,issuedAt,expiresAt,signature:sign(null,Buffer.from(canonical(statement)),privateKey).toString('hex')};
  }};
  const authority={readTrustedTime:()=>witnessState.now,isWitnessKeyCurrent(statement){
   witnessState.checks++;
   return statement.enrollment.keyFingerprint===keyFingerprint&&witnessState.isCurrent();
  }};
  return new ZksyncV3SignedFinalityWitness({...enrollment,publicKeyHex:key.subarray(-32).toString('hex')},transport,authority);
 };
 const make=()=>new ZksyncV3QuoteReview(admission,witness(),ports);
 return {events,admission,finality,witness,ports,make,retired,completed,witnessState};
}
const reviewInput={operationId,peerIds};

test('requires the real signed witness verifier before consuming a claim',async()=>{
 const {admission,finality,witness,ports,events}=reviewFixture();
 const overridden=witness();
 overridden.readFinalityWitness=finality.readFinalityWitness;
 const currentnessOverride=witness();
 currentnessOverride.assertWitnessesCurrent=()=>true;
 for(const candidate of [finality,overridden,currentnessOverride,Object.create(ZksyncV3SignedFinalityWitness.prototype)]){
  assert.throws(()=>new ZksyncV3QuoteReview(admission,candidate,ports),reviewDenied);
 }
 assert.deepEqual(events,[]);
 assert.equal((await new ZksyncV3QuoteReview(admission,witness(),ports).review(planText,reviewInput)).amountOut,'15153889');
});

test('withholds output if the earliest witness expires before durable completion',async()=>{
 const pending=reviewFixture();
 pending.witnessState.isCurrent=()=>{
  if(pending.witnessState.checks===5)pending.witnessState.now=105;
  return true;
 };
 await assert.rejects(pending.make().review(planText,reviewInput),reviewDenied);
 assert.equal(pending.witnessState.checks,8);
 assert.ok(pending.retired.has(operationId));
 assert.equal(pending.completed.size,0);
});

test('withholds output if witness trust is lost during durable completion',async()=>{
 for(const loseTrust of [
  state=>{state.now=105;},
  state=>{state.isCurrent=()=>false;},
 ]){
  const pending=reviewFixture();
  const complete=pending.admission.completeReview;
  pending.admission.completeReview=function(completion){
   const done=complete.call(this,completion);
   loseTrust(pending.witnessState);
   return done;
  };
  const review=pending.make();
  await assert.rejects(review.review(planText,reviewInput),reviewDenied);
  assert.ok(pending.completed.has(operationId));
  assert.equal(pending.retired.size,0);
  await assert.rejects(review.review(planText,reviewInput),reviewDenied);
 }
});

test('withholds output without completion acknowledgement and retires known claims on failure',async()=>{
 const pending=reviewFixture();
 let attempts=0;
 pending.admission.completeReview=()=>{attempts++;return false;};
 await assert.rejects(pending.make().review(planText,reviewInput),reviewDenied);
 assert.equal(attempts,1);
 assert.ok(pending.retired.has(operationId));
 const invalid=reviewFixture();
 invalid.ports[0].readReviewBatch=()=>null;
 await assert.rejects(invalid.make().review(planText,reviewInput),reviewDenied);
 assert.ok(invalid.retired.has(operationId));
});

test('requires a positive ancestry reply bound to the other peer’s verified head',async()=>{
 for(const change of [
  (reply,query)=>({...reply,requestDigest:digest({...query,otherPeerFinalizedHead:null})}),
  reply=>({...reply,ancestryVerified:false}),
  ({ancestryVerified,...reply})=>reply,
 ]){
  const {events,finality,make}=reviewFixture((stage,index)=>{
   const offset=(stage==='before'?1:3)+index;
   return [offset,mockHash(String(offset))];
  });
  const read=finality.readFinalityWitness;
  finality.readFinalityWitness=query=>{
   const reply=read(query);
   return query.peerId===peerIds[1]?change(reply,query):reply;
  };
  await assert.rejects(make().review(planText,reviewInput),reviewDenied);
  assert.equal(events.at(-1),'witness:before:1');
 }
});

test('a same-phase peer conflict stops before the second witness request',async()=>{
 for(const [stage,second] of [
  ['before',[1,mockHash('2')]],['before',[2,mockHash('1')]],
  ['after',[2,mockHash('3')]],['after',[3,mockHash('2')]],
 ]){
  const {events,make}=reviewFixture((phase,index)=>{
   if(phase===stage&&index===1)return second;
   return phase==='before'?[1,mockHash('1')]:[2,mockHash('2')];
  });
  await assert.rejects(make().review(planText,reviewInput),reviewDenied);
  assert.equal(events.at(-1),stage+':1');
  assert.ok(events.includes('witness:'+stage+':0'));
 }
});

test('rejects invalid witness context before contacting the next peer in either phase',async()=>{
 for(const [stage,field,value] of [
  ['before','operationId','9'.repeat(64)],
  ['before','chainId',1],
  ['after','requestDigest','9'.repeat(64)],
  ['after','reviewedBlockHash',mockHash('f')],
 ]){
  const {finality,make,events}=reviewFixture();
  const read=finality.readFinalityWitness;
  finality.readFinalityWitness=query=>{
   const reply=read(query);
   if(events.at(-1)!=='witness:'+stage+':0')return reply;
   return {...reply,witness:{...reply.witness,[field]:value}};
  };
  await assert.rejects(make().review(planText,reviewInput),reviewDenied);
  assert.equal(events.at(-1),'witness:'+stage+':0');
 }
});

test('final witnesses bind each peer’s starting and advancing head to the exact request',async()=>{
 const head=(stage,index)=>{
  const offset=(stage==='before'?1:3)+index;
  return [offset,mockHash(String(offset))];
 };
 const valid=reviewFixture(head);
 assert.equal((await valid.make().review(planText,reviewInput)).amountOut,'15153889');
 const invalid=reviewFixture(head);
 const read=invalid.finality.readFinalityWitness;
 invalid.finality.readFinalityWitness=query=>{
  const reply=read(query);
  if(query.previousFinalizedHead===null)return reply;
  return {...reply,requestDigest:digest({...query,previousFinalizedHead:null})};
 };
 await assert.rejects(invalid.make().review(planText,reviewInput),reviewDenied);
 assert.equal(invalid.events.at(-1),'witness:after:0');
});

test('rejects a regressed or conflicting final head before requesting another witness',async()=>{
 for(const afterHead of [[0,plan.block_hash],[1,mockHash('f')],[2,mockHash('f')],[3,mockHash('1')]]){
  const {events,make}=reviewFixture((stage,index)=>stage==='after'&&index===0?
   afterHead:[index+1,mockHash(String(index+1))]);
  await assert.rejects(make().review(planText,reviewInput),reviewDenied);
  assert.equal(events.at(-1),'after:0');
 }
});

test('rejects invalid anchors before asking the witness in either phase',async()=>{
 for(const [stage,change] of [
  ['before',reply=>{reply.replies[0].response.result='0x1';}],
  ['before',reply=>{
   const response=reply.replies[1].response;
   response.result={...response.result,hash:mockHash('f')};
  }],
  ['before',reply=>{reply.replies[2].response.id='unexpected';}],
  ['after',reply=>{reply.replies[2].response.result.number='0x0';}],
  ['after',reply=>{reply.replies[2].response.result.hash=mockHash('0');}],
 ]){
  const {ports,make,events}=reviewFixture();
  const read=ports[0].readReviewBatch;
  ports[0].readReviewBatch=query=>{
   const reply=read(query);
   if(events.at(-1)===stage+':0')change(reply);
   return reply;
  };
  await assert.rejects(make().review(planText,reviewInput),reviewDenied);
  assert.equal(events.at(-1),stage+':0');
 }
});

test('rejects batches for another claim, peer, or read order before requesting finality',async()=>{
 for(const change of [
  (reply,query)=>({...reply,requestDigest:digest({...query,scope:{...query.scope,claimId:'9'.repeat(64)}})}),
  (reply,query)=>({...reply,requestDigest:digest({...query,peerId:peerIds[1]})}),
  (reply,query)=>({...reply,requestDigest:digest({...query,reads:[...query.reads].reverse()})}),
  reply=>({...reply,protocol:'imortal-zksync-v3-review-batch-v1'}),
  reply=>reply.replies,
 ]){
  const {ports,make,events}=reviewFixture();
  const read=ports[0].readReviewBatch;
  ports[0].readReviewBatch=query=>change(read(query),query);
  await assert.rejects(make().review(planText,reviewInput),reviewDenied);
  assert.deepEqual(events,['before:0']);
 }
});

test('rejects witness replies for a different claim, peer or observed head before deployment reads',async()=>{
 for(const change of [
  reply=>({...reply,claimId:'9'.repeat(64)}),
  reply=>({...reply,peerId:peerIds[1]}),
  reply=>({...reply,witness:{...reply.witness,finalizedBlockHash:mockHash('f')}}),
  reply=>({...reply,witness:{...reply.witness,finalizedBlockNumber:'0x1'}}),
  reply=>reply.witness,
 ]){
  const {finality,make,events}=reviewFixture();
  const read=finality.readFinalityWitness;
  finality.readFinalityWitness=query=>change(read(query));
  await assert.rejects(make().review(planText,reviewInput),reviewDenied);
  assert.deepEqual(events,['before:0','witness:before:0']);
 }
});

test('protected review coordinator runs both peers in sequence and returns only the indicative output',async()=>{
 const {make,events}=reviewFixture();
 assert.deepEqual(await make().review(planText,reviewInput),
  {chainId:324,blockHash:plan.block_hash,amountOut:'15153889',indicativeOnly:true,executionAuthorized:false});
 assert.deepEqual(events,['before:0','witness:before:0','before:1','witness:before:1','deployment:0','deployment:1',
  'quote:0','quote:1','after:0','witness:after:0','after:1','witness:after:1']);
});

test('requires a consumed claim bound to the exact operation, peers and plan before any read',async()=>{
 let hooks=0;
 for(const change of [()=>true,claim=>({...claim,operationId:'2'.repeat(64)}),
  claim=>({...claim,peerIds:[...peerIds].reverse()}),claim=>({...claim,planSha256:'0'.repeat(64)}),
  claim=>({...claim,claimId:'0'.repeat(64)}),claim=>({...claim,get claimId(){hooks++;return null;}})]){
  const {events,admission,make}=reviewFixture();
  const consume=admission.consumeReview.bind(admission);
  admission.consumeReview=scope=>change(consume(scope));
  await assert.rejects(make().review(planText,reviewInput),reviewDenied);
  assert.deepEqual(events,[]);
 }
 assert.equal(hooks,0);
});

test('a concurrent or later review cannot reuse the consumed authorization',async()=>{
 const {events,make}=reviewFixture();
 const authorization=make();
 const [first,second]=await Promise.allSettled([authorization.review(planText,reviewInput),make().review(planText,reviewInput)]);
 assert.equal(first.status,'fulfilled');
 assert.equal(second.status,'rejected');
 assert.equal(second.reason.message,reviewDenied.message);
 await assert.rejects(make().review(planText,reviewInput),reviewDenied);
 assert.equal(events.filter(event=>event.startsWith('quote:')).length,2);
});

test('a lost consume acknowledgement denies all reads and does not reopen the claim',async()=>{
 const {events,admission,make}=reviewFixture();
 const consume=admission.consumeReview.bind(admission);
 admission.consumeReview=scope=>{
  if(consume(scope))throw Error('fixture acknowledgement lost');
  return null;
 };
 await assert.rejects(make().review(planText,reviewInput),reviewDenied);
 await assert.rejects(make().review(planText,reviewInput),reviewDenied);
 assert.deepEqual(events,[]);
});

const channelDenied={message:'ZKSYNC_V3_REVIEW_AUTHORITY_CHANNEL_REQUIRED'};
const wireScope={...reviewInput,planSha256:'1e781b2872957ba62263a490b0cd8525a90520cf39560bc69e6ae4632f591f2d'};
function authorityReply(request,result){
 assert.equal(request.protocol,'imortal-zksync-v3-review-authority-v1');
 assert.match(request.nonce,/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
 return {protocol:'imortal-zksync-v3-review-authority-reply-v1',action:request.action,nonce:request.nonce,
  requestDigest:digest(request),result};
}

test('review client shares the canonical consume transcript with the custody protocol',()=>{
 const result=authorityReply({protocol:'imortal-zksync-v3-review-authority-v1',action:'consume',
  nonce:'11111111-1111-4111-8111-111111111111',scope:{...wireScope,peerIds:['2'.repeat(64),'3'.repeat(64)]}},null);
 assert.equal(result.requestDigest,'33ce6c5c18998cffc05f01eb0568d82bea9aeb99aca5d58bdf2934efcd2fa3db');
});

test('review client carries the full coordinator through canonical authority frames',async()=>{
 const {admission,witness,ports,completed}=reviewFixture();
 const nonces=new Set();
 const client=new ZksyncV3ReviewAuthorityClient(new ZksyncV3ReviewAuthorityWireTransport({exchangeFrame(frame){
  const request=JSON.parse(frame.toString('ascii'));
  assert.equal(frame.toString('ascii'),canonical(request));
  assert.ok(!nonces.has(request.nonce));
  nonces.add(request.nonce);
  const methods={consume:'consumeReview',current:'isReviewCurrent',
   retire:'retireReview',complete:'completeReview'};
  const scope=Object.freeze({...request.scope,peerIds:Object.freeze(request.scope.peerIds)});
  const result=admission[methods[request.action]](scope);
  return Buffer.from(canonical(authorityReply(request,result)),'ascii');
 }}));
 const result=await new ZksyncV3QuoteReview(client,witness(),ports).review(planText,reviewInput);
 assert.equal(result.amountOut,'15153889');
 assert.equal(result.executionAuthorized,false);
 assert.ok(nonces.size>2);
 assert.equal(completed.get(operationId),digest(result));
});

test('authority byte transport rejects ambiguous, oversized and shared reply frames',async()=>{
 const good=request=>canonical(authorityReply(request,{...wireScope,claimId:'5'.repeat(64)}));
 for(const change of [
  wire=>Buffer.from(wire+'\n'),
  wire=>Buffer.from(wire.replace('"action":"consume"','"action":"current","action":"consume"')),
  wire=>Buffer.from(wire.slice(0,-1)),
  wire=>Buffer.concat([Buffer.from([0xff]),Buffer.from(wire)]),
  ()=>new Uint8Array(1025),()=>new Uint8Array(new SharedArrayBuffer(1)),
  wire=>wire,
 ]){
  const client=new ZksyncV3ReviewAuthorityClient(new ZksyncV3ReviewAuthorityWireTransport({
   exchangeFrame:frame=>change(good(JSON.parse(frame.toString('ascii')))),
  }));
  await assert.rejects(client.consumeReview(wireScope),channelDenied);
 }
});

test('review client rejects mismatched wire fields, claim scope and prior responses',async()=>{
 for(const change of [reply=>({...reply,action:'current'}),reply=>({...reply,protocol:'other'}),
  reply=>({...reply,nonce:'unmatched'}),reply=>({...reply,requestDigest:'0'.repeat(64)}),
  reply=>({...reply,result:{...reply.result,peerIds:[...peerIds].reverse()}})]){
  const client=new ZksyncV3ReviewAuthorityClient({exchange:request=>change(authorityReply(request,{...wireScope,claimId:'5'.repeat(64)}))});
  await assert.rejects(client.consumeReview(wireScope),channelDenied);
 }
 let saved;
 const client=new ZksyncV3ReviewAuthorityClient({exchange(request){
  saved??=authorityReply(request,{...wireScope,claimId:'5'.repeat(64)});
  return saved;
 }});
 assert.equal((await client.consumeReview(wireScope)).claimId,'5'.repeat(64));
 await assert.rejects(client.consumeReview(wireScope),channelDenied);
});

test('review client rejects active scopes, negative currentness and callback replacement',async()=>{
 let calls=0,hooks=0;
 const transport={exchange(request){calls++;return authorityReply(request,false);}};
 const client=new ZksyncV3ReviewAuthorityClient(transport);
 await assert.rejects(client.consumeReview({...wireScope,get operationId(){hooks++;return operationId;}}),channelDenied);
 assert.deepEqual([calls,hooks],[0,0]);
 await assert.rejects(client.isReviewCurrent({...wireScope,claimId:'5'.repeat(64)}),channelDenied);
 assert.equal(calls,1);
 transport.exchange=()=>{calls++;};
 await assert.rejects(client.consumeReview(wireScope),channelDenied);
 assert.equal(calls,1);
});

test('review currentness is required before any read and again before result release',async()=>{
 const early=reviewFixture();
 early.admission.active=false;
 await assert.rejects(early.make().review(planText,reviewInput),reviewDenied);
 assert.deepEqual(early.events,[]);
 const late=reviewFixture();
 const witness=late.finality.readFinalityWitness;
 late.finality.readFinalityWitness=query=>{
  const value=witness(query);
  if(late.events.at(-1)==='witness:after:1')late.admission.active=false;
  return value;
 };
 await assert.rejects(late.make().review(planText,reviewInput),reviewDenied);
 assert.equal(late.events.at(-1),'witness:after:1');
});

test('review rejects aliased ports and stops before quoting on callback drift',async()=>{
 const {events,admission,witness,ports,make}=reviewFixture();
 assert.throws(()=>new ZksyncV3QuoteReview(admission,witness(),[ports[0],ports[0]]),reviewDenied);
 const read=ports[1].readReviewBatch;
 let replacements=0;
 ports[1].readReviewBatch=query=>{
  const result=read(query);
  if(query.reads.length===22)ports[0].readReviewBatch=()=>{replacements++;};
  return result;
 };
 await assert.rejects(make().review(planText,reviewInput),reviewDenied);
 assert.equal(replacements,0);
 assert.equal(events.at(-1),'deployment:1');
});

test('review snapshots replies before a later port can rewrite prior evidence',async()=>{
 const {events,ports,make}=reviewFixture();
 const primary=ports[0].readReviewBatch;
 const secondary=ports[1].readReviewBatch;
 let priorReply,correct;
 ports[0].readReviewBatch=query=>{
  const result=primary(query);
  if(query.reads.length===22){
   priorReply=result.replies.at(-1).response;
   correct=priorReply.result;
   priorReply.result=mockHash('0');
  }
  return result;
 };
 ports[1].readReviewBatch=query=>{
  if(query.reads.length===22)priorReply.result=correct;
  return secondary(query);
 };
 await assert.rejects(make().review(planText,reviewInput),reviewDenied);
 assert.equal(events.at(-1),'deployment:1');
});

test('requires matched witness bindings for stable and advancing finality',()=>{
 const before=phase(anchors.beforeRequests,0,plan.block_hash);
 for(const after of [phase(anchors.afterRequests,0,plan.block_hash),phase(anchors.afterRequests,1,mockHash('1'))]){
  const result=anchors.verify(...before,...after);
  assert.deepEqual(result,{chainId:324,blockHash:plan.block_hash,anchorBindingsMatched:true,executionAuthorized:false});
  assert.ok(Object.isFrozen(result));
 }
});

test('rejects phase and operation substitution or missing and mismatched witnesses',()=>{
 const before=phase(anchors.beforeRequests,1,mockHash('1'));
 const [replies,witness]=phase(anchors.afterRequests,1,mockHash('1'));
 for(const value of [undefined,true,before[1],{...witness,operationId:'2'.repeat(64)},
  {...witness,finalizedBlockNumber:'0x1'},{...witness,finalizedBlockHash:mockHash('2')},
  {...witness,reviewedBlockHash:mockHash('2')},{...witness,chainId:1}]){
  assert.throws(()=>anchors.verify(...before,replies,value),anchorDenied);
 }
 assert.throws(()=>anchors.verify(...before,...before),anchorDenied);
});

test('rejects finality regression, same-height conflicts and reused hashes at a new height',()=>{
 const before=phase(anchors.beforeRequests,2,mockHash('1'));
 for(const [offset,hash] of [[-1,mockHash('2')],[0,mockHash('2')],[1,mockHash('2')],
  [2,mockHash('2')],[3,mockHash('1')],[3,mockHash('0')],[3,plan.block_hash]]){
  assert.throws(()=>anchors.verify(...before,...phase(anchors.afterRequests,offset,hash)),anchorDenied);
 }
});

test('rejects malformed or wrong chain and reviewed block results without invoking accessors',()=>{
 const before=phase(anchors.beforeRequests,1,mockHash('1'));
 let hooks=0;
 for(const result of [{number:'0x1',hash:plan.block_hash},{number:plan.anchor_checks[1].expect.number,hash:mockHash('2')},
  {get number(){hooks++;return '0x1';},hash:plan.block_hash}]){
  const after=phase(anchors.afterRequests,1,mockHash('1'));
  after[0][1].response.result=result;
  assert.throws(()=>anchors.verify(...before,...after),anchorDenied);
 }
 const after=phase(anchors.afterRequests,1,mockHash('1'));
 after[0][0].response.result=324;
 assert.throws(()=>anchors.verify(...before,...after),anchorDenied);
 assert.equal(hooks,0);
});
