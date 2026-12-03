import catalog from '../../account-authentication-host/wwwroot/exchange-catalog.json' with {type:'json'};
import {randomUUID,randomBytes,createHash,verify} from 'node:crypto';
import {canonical} from './I_Mortal-public-canonical.mjs';
import {validManualExecutionSigner,snapshotManualExecutionSigner} from './manual-tee-signer.mjs';
import {validateChatTransaction} from '../../account-authentication-host/wwwroot/bankr-chat-intents.mjs';
import {verifiedTradingApprovalKey} from './trading-approval-key.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {I_MortalGrantSnapshot} from './grant-snapshot.mjs';
import {snapshotManualPlanData} from './manual-plan-snapshot.mjs';
import {performance} from 'node:perf_hooks';
import {requireAcceptedTreasuryJitSigning} from './treasury-jit-signing.mjs';
const hash=value=>createHash('sha256').update(canonical(value)).digest('hex');
const same=(a,b)=>['accountId','agentId','ownerDeviceId','sessionId'].every(k=>a?.[k]&&a[k]===b?.[k]);
const frozen=value=>{if(value&&typeof value==='object'){Object.values(value).forEach(frozen);Object.freeze(value);}return value;};
// Manual one-shot wallet actions are platform-fee exempt, including chat actions.
// Autonomous I-Mortal agent trades use LocalTradingAgent and its separate fee gate.
// This coordinator is installed ONLY by the trusted native composition. It does
// not accept browser consent booleans, signatures, quotes or signer references.
export class ChatTransactionCoordinator{
 #history;#host;#clock;#monotonic;#pending=new Map();#busy=new Set();#lastTime=-1;#lastTick=-1;#effectiveTime=-1;#anchorTick=-1;
 constructor({nativeHost,clock=Date.now,monotonicClock=()=>performance.now(),transactionHistory}){
  if(typeof clock!=='function'||typeof monotonicClock!=='function')throw Error('TRUSTED_CURRENT_TIME_REQUIRED');
  this.#host=nativeHost;this.#clock=clock;this.#monotonic=monotonicClock;this.#history=transactionHistory;
 }
 #now(){
  const now=this.#clock(),tick=this.#monotonic();
  if(!Number.isSafeInteger(now)||now<0||now<this.#lastTime||!Number.isFinite(tick)||tick<0||tick<this.#lastTick)throw Error('TRUSTED_CURRENT_TIME_REQUIRED');
  // Compute elapsed time from a fixed anchor: repeatedly adding tiny deltas
  // to a large epoch timestamp can round every delta away.
  const projected=this.#lastTick<0?now:this.#effectiveTime+(tick-this.#anchorTick);
  const effective=Math.max(now,projected);
  if(!Number.isFinite(effective)||effective>Number.MAX_SAFE_INTEGER)throw Error('TRUSTED_CURRENT_TIME_REQUIRED');
  if(this.#lastTick<0||now>projected){this.#effectiveTime=now;this.#anchorTick=tick;}
  this.#lastTime=now;this.#lastTick=tick;
  return Math.floor(effective);
 }
 async #caller(session){return I_MortalCallerIdentity(await this.#host.authenticateCaller(session));}
 #executor(){if(this.#host.liveExecutionEnabled!==true)throw Error('LIVE_EXECUTION_DISABLED');const executor=this.#host.chatTransactions;if(!executor||['verifyPreparedExecution','verifyOneShotPolicy','prepare','reserve','signViaTeeGateway','verifySignedExecution','prepareBroadcast','submit','record','verifyReceipt'].some(k=>typeof executor[k]!=='function')||typeof this.#host.requestChatTransactionBiometric!=='function')throw Error('CHAT_TRANSACTION_NOT_CONFIGURED');return executor;}
 async prepare(session,request){
  // I_Mortal deny before clocks, caller ports or journal effects until native acceptance.
  requireAcceptedTreasuryJitSigning();
  this.#now();
  let intent;try{intent=validateChatTransaction(I_MortalGrantSnapshot(request),catalog.providers);}catch{throw Error('CHAT_PLAN_INVALID');}
  const caller=await this.#caller(session),executor=this.#executor();
  let signer;try{signer=snapshotManualExecutionSigner(await this.#host.resolveManualExecutionSigner?.(caller));}catch{throw Error('CHAT_CONNECTIONS_REQUIRED');}
  if(!validManualExecutionSigner(signer))throw Error('CHAT_CONNECTIONS_REQUIRED');
  if(!same(caller,await this.#caller(session)))throw Error('CHAT_APPROVAL_EXPIRED');
  let result;try{result=snapshotManualPlanData(await executor.prepare(caller,intent,signer));}catch{throw Error('CHAT_TRANSACTION_NOT_CONFIGURED');}
  // Exact payload (including all approvals, destination, limits, fees, nonce and
  // chain) is prepared/simulated by a verified native execution adapter.
  if(result?.simulated!==true||result.accountId!==caller.accountId||result.ownerDeviceId!==caller.ownerDeviceId||hash(result.intent)!==hash(intent)||typeof result.summary!=='string'||!result.summary||result.summary.length>4000||!result.payload||typeof result.payload!=='object'||!Number.isSafeInteger(result.expiresAt)||result.expiresAt<=this.#now()||result.expiresAt>this.#now()+120000)throw Error('CHAT_TRANSACTION_NOT_CONFIGURED');
  if(!same(caller,await this.#caller(session))||result.expiresAt<=this.#now())throw Error('CHAT_APPROVAL_EXPIRED');
  try{if(await executor.verifyPreparedExecution(caller,intent,result)!==true)throw Error();}catch{throw Error('CHAT_TRANSACTION_NOT_CONFIGURED');}
  if(!same(caller,await this.#caller(session))||result.expiresAt<=this.#now())throw Error('CHAT_APPROVAL_EXPIRED');
  try{if(await executor.verifyOneShotPolicy(caller,signer,result)!==true)throw Error();}catch{throw Error('CHAT_TRANSACTION_NOT_CONFIGURED');}
  if(!same(caller,await this.#caller(session))||result.expiresAt<=this.#now())throw Error('CHAT_APPROVAL_EXPIRED');
  const plan=frozen(structuredClone({intent,payload:result.payload,summary:result.summary,expiresAt:result.expiresAt,signer}));
  const id=randomUUID(),digest=hash(plan);
  for(const [key,entry] of this.#pending)if(entry.plan.expiresAt<=this.#now())this.#pending.delete(key);
  if(this.#pending.size>=100)throw Error('CHAT_TRANSACTION_NOT_CONFIGURED');
  this.#pending.set(id,{caller:{...caller},plan,digest});
  return {requestId:id,summary:plan.summary,intent:plan.intent,expiresAt:plan.expiresAt,requiresFreshBiometric:true,submitted:false};
 }
 async execute(session,requestId){
  // I_Mortal deny before clocks, caller ports or journal effects until native acceptance.
  requireAcceptedTreasuryJitSigning();
  this.#now();
  const caller=await this.#caller(session),entry=this.#pending.get(requestId),executor=this.#executor();
  if(!entry||!same(caller,entry.caller)||entry.plan.expiresAt<=this.#now())throw Error('CHAT_APPROVAL_EXPIRED');
  if(this.#busy.has(requestId))throw Error('CHAT_APPROVAL_CONSUMED');this.#busy.add(requestId);this.#pending.delete(requestId);
  const challenge={version:1,purpose:'imortal-chat-one-transaction',requestId,accountId:caller.accountId,agentId:caller.agentId,ownerDeviceId:caller.ownerDeviceId,sessionId:caller.sessionId,planDigest:entry.digest,nonce:randomBytes(32).toString('base64url'),issuedAt:this.#now(),expiresAt:Math.min(entry.plan.expiresAt,this.#now()+60000)};
  const bytes=Buffer.from(canonical(challenge));let reserved=false,activity=null;
  try{
   const owner=await verifiedTradingApprovalKey(this.#host,caller);
   if(!same(caller,await this.#caller(session))||this.#now()>=challenge.expiresAt)throw Error('CHAT_APPROVAL_EXPIRED');
   // The native OS prompt shows the exact trusted summary. Its crypto operation
   // uses the separate trading approval key, never the registration/owner key.
   const proof=await this.#host.requestChatTransactionBiometric({caller:Object.freeze({...caller}),challenge:bytes,summary:entry.plan.summary,modality:owner.biometricModality,approvalKeyFingerprint:owner.keyFingerprint,ownerKeyUseAllowed:false});
   if(!Buffer.isBuffer(proof)||proof.length!==64||!verify('sha256',bytes,{key:owner.publicKey,dsaEncoding:'ieee-p1363'},proof))throw Error('CHAT_BIOMETRIC_REQUIRED');
   if(!same(caller,await this.#caller(session))||this.#now()>=challenge.expiresAt||hash(entry.plan)!==entry.digest)throw Error('CHAT_APPROVAL_EXPIRED');
   const currentSigner=snapshotManualExecutionSigner(await this.#host.resolveManualExecutionSigner?.(caller));
   if(!validManualExecutionSigner(currentSigner)||hash(currentSigner)!==hash(entry.plan.signer))throw Error('CHAT_CONNECTIONS_REQUIRED');
   // Durable single-use reservation happens before any remote signing attempt.
   // An ambiguous signing/broadcast outcome is never retried automatically.
   await executor.reserve({accountId:caller.accountId,requestId,planDigest:entry.digest,expiresAt:challenge.expiresAt});reserved=true;
   if(typeof this.#history?.record!=='function')throw Error('DURABLE_TRANSACTION_HISTORY_REQUIRED');
   activity={id:'manual:'+requestId,type:entry.plan.intent.action,status:'pending',network:entry.plan.intent.network,asset:entry.plan.intent.asset,amount:entry.plan.intent.amount,amountFormat:'display',direction:entry.plan.intent.action==='send'?'out':'exchange',reference:null,createdAt:this.#now(),updatedAt:this.#now(),origin:'manual',mode:'live',fees:[{kind:'network',status:'unavailable',amount:null,asset:'native',network:entry.plan.intent.network},{kind:'platform',status:'waived',amount:'0',asset:'USDC',network:'base'}]};
   if(entry.plan.intent.recipient)activity.to=entry.plan.intent.recipient;
   if(entry.plan.intent.outputAsset)activity.counterAsset=entry.plan.intent.outputAsset;
   if(entry.plan.intent.exchangeId)activity.venue=entry.plan.intent.exchangeId;
   await this.#history.record(caller.accountId,activity);
   if(this.#now()>=challenge.expiresAt)throw Error('CHAT_APPROVAL_EXPIRED');
   if(await executor.verifyOneShotPolicy(caller,currentSigner,{intent:entry.plan.intent,payload:entry.plan.payload})!==true)throw Error('CHAT_BIOMETRIC_REQUIRED');
   if(!same(caller,await this.#caller(session))||this.#now()>=challenge.expiresAt)throw Error('CHAT_APPROVAL_EXPIRED');
   const signed=await executor.signViaTeeGateway({caller,plan:entry.plan,authorization:{challenge,deviceProof:proof.toString('base64url')},authority:'single-transaction',ownerPrivateKeyExportAllowed:false});
   if(await executor.verifySignedExecution(entry.plan,signed)!==true||this.#now()>=challenge.expiresAt||!same(caller,await this.#caller(session)))throw Error('CHAT_APPROVAL_EXPIRED');
   const latestSigner=snapshotManualExecutionSigner(await this.#host.resolveManualExecutionSigner?.(caller)),latestOwner=await verifiedTradingApprovalKey(this.#host,caller);
   if(!validManualExecutionSigner(latestSigner)||hash(latestSigner)!==hash(entry.plan.signer)||latestOwner?.hardwareVerified!==true||latestOwner.biometricPerUse!==true||!verify('sha256',bytes,{key:latestOwner.publicKey,dsaEncoding:'ieee-p1363'},proof))throw Error('CHAT_APPROVAL_EXPIRED');
   if(!same(caller,await this.#caller(session))||this.#now()>=challenge.expiresAt)throw Error('CHAT_APPROVAL_EXPIRED');
   const broadcast=structuredClone(await executor.prepareBroadcast({caller:structuredClone(caller),requestId,plan:structuredClone(entry.plan),signed:structuredClone(signed)}));
   if(!broadcast||Object.keys(broadcast).sort().join(',')!=='broadcast,reference,state'||broadcast.broadcast!==false||broadcast.state!=='signed'||typeof broadcast.reference!=='string'||!broadcast.reference||broadcast.reference.length>256||/[\x00-\x1f\x7f]/.test(broadcast.reference))throw Error('CHAT_TRANSACTION_UNCERTAIN');
   activity.reference=broadcast.reference;activity.status='signed';activity.updatedAt=this.#now();
   // A failed or interrupted write must never lead to a broadcast. The native
   // executor independently binds this reference to its durable signed journal.
   const protectedRecord=typeof executor.publishSignedHistory==='function'?structuredClone(activity):null;
   await this.#history.record(caller.accountId,activity);
   if(protectedRecord!==null){
    if(!same(caller,await this.#caller(session))||this.#now()>=challenge.expiresAt)throw Error('CHAT_APPROVAL_EXPIRED');
    await executor.publishSignedHistory(caller,requestId,protectedRecord);
   }
   if(!same(caller,await this.#caller(session))||this.#now()>=challenge.expiresAt||await executor.verifyOneShotPolicy(caller,currentSigner,{intent:entry.plan.intent,payload:entry.plan.payload})!==true||await executor.verifySignedExecution(entry.plan,signed)!==true)throw Error('CHAT_APPROVAL_EXPIRED');
   if(!same(caller,await this.#caller(session))||this.#now()>=challenge.expiresAt)throw Error('CHAT_APPROVAL_EXPIRED');
   const receipt=await executor.submit(entry.plan,signed,{idempotencyKey:requestId});
   if(receipt?.reference!==broadcast.reference)throw Error('CHAT_TRANSACTION_UNCERTAIN');
   activity.status='submitted';activity.updatedAt=this.#now();await this.#history.record(caller.accountId,activity);
   if(await executor.verifyReceipt(caller,entry.plan,receipt)!==true||typeof receipt?.reference!=='string'||!receipt.reference||receipt.reference.length>256||/[\x00-\x1f\x7f]/.test(receipt.reference)||!['pending','confirmed'].includes(receipt.status))throw Error('CHAT_TRANSACTION_UNCERTAIN');
   await executor.record({accountId:caller.accountId,requestId,type:entry.plan.intent.action,status:receipt.status,reference:receipt.reference,network:entry.plan.intent.network,asset:entry.plan.intent.asset,amount:entry.plan.intent.amount});
   if(Array.isArray(receipt.fees))activity.fees=receipt.fees;
   activity.status=receipt.status;activity.updatedAt=this.#now();await this.#history.record(caller.accountId,activity);
   return {submitted:true,status:receipt.status,reference:receipt.reference,requestId};
  }catch(error){if(reserved){if(activity){activity.status='uncertain';activity.updatedAt=this.#now();await this.#history.record(caller.accountId,activity).catch(()=>{});}await Promise.resolve().then(()=>executor.record({accountId:caller.accountId,requestId,status:'uncertain'})).catch(()=>{});throw Error('CHAT_TRANSACTION_UNCERTAIN');}throw error;}
  finally{this.#busy.delete(requestId);}
 }
}
