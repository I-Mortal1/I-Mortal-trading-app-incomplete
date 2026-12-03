// Local protected-host candidate. The host supplies independent mapping authority.
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {canonical,digest} from './I_Mortal-public-canonical.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {publicReply} from './public-native-reply.mjs';

const code='PROTECTED_MANUAL_SETTLEMENT_MAPPING_DENIED_OR_UNCERTAIN';
const deny=()=>{throw Error(code);};
const exact=(value,pattern)=>typeof value==='string'&&pattern.exec(value)?.[0]===value;
const identifier=/^[A-Za-z0-9_.:-]{1,160}$/;

export function createManualSettlementTargetRegistry(db,authority){
 const current=pinGateway(authority,['requireMappingCurrent'],code);
 db.exec(`CREATE TABLE IF NOT EXISTS wallet_settlement_targets (
  request_id TEXT PRIMARY KEY, account TEXT NOT NULL, device TEXT NOT NULL,
  session TEXT NOT NULL, agent TEXT NOT NULL, plan_digest TEXT NOT NULL,
  chain TEXT NOT NULL, reference TEXT NOT NULL, page INTEGER NOT NULL,
  record_id TEXT NOT NULL,
  UNIQUE(account, device, session, record_id),
  UNIQUE(account, device, session, chain, reference)
 );
 CREATE INDEX IF NOT EXISTS wallet_settlement_target_page
 ON wallet_settlement_targets(account,device,session,page)`);
 const select=db.prepare(`SELECT request_id AS requestId, account AS accountId,
  device AS ownerDeviceId, session AS sessionId, agent AS agentId, plan_digest AS planDigest,
  chain AS chainId, reference, page, record_id AS recordId
  FROM wallet_settlement_targets
  WHERE request_id=? AND account=? AND device=? AND session=? AND agent=?`);
 const insert=db.prepare(`INSERT INTO wallet_settlement_targets
  (request_id, account, device, session, agent, plan_digest, chain, reference, page, record_id)
  SELECT request_id, account, device, session, ?, plan_digest, chain, lower(tx_hash), ?, ?
  FROM wallet_executions AS execution
  WHERE request_id=? AND account=? AND device=? AND session=? AND plan_digest=? AND chain=?
  AND lower(tx_hash)=? AND state IN ('signed','broadcasting','pending','uncertain','confirmed','failed')
  AND json_array_length(?) + (SELECT COUNT(*) FROM wallet_settlement_targets AS reserved
   WHERE reserved.account=execution.account AND reserved.device=execution.device
   AND reserved.session=execution.session AND reserved.page=?
   AND reserved.record_id NOT IN (SELECT value FROM json_each(?)))
   + CASE WHEN ? IN (SELECT value FROM json_each(?)) THEN 0 ELSE 1 END <= 50
  ON CONFLICT(request_id) DO NOTHING`);
 const read=(owner,requestId)=>select.get(requestId,owner.accountId,owner.ownerDeviceId,owner.sessionId,owner.agentId)??null;
 const reader=Object.freeze({
  readSettlementTarget(caller,requestId){
   const owner=I_MortalCallerIdentity(caller);
   if(!exact(requestId,identifier))deny();
   const row=read(owner,requestId);
   return row===null?null:Object.freeze(row);
  },
 });
 return Object.freeze({
  reader,
  async bindSettlementTarget(caller,draft,observedIds){
   const operation=new I_MortalBoundedOperation();
   try{
    const owner=I_MortalCallerIdentity(caller),input=publicReply(draft),ids=publicReply(observedIds);
    if(!input||Object.keys(input).sort().join(',')!=='chainId,page,planDigest,recordId,reference,requestId'||
       !exact(input.requestId,identifier)||!exact(input.recordId,identifier)||
       !exact(input.planDigest,/^[a-f0-9]{64}$/)||!exact(input.chainId,/^[1-9][0-9]{0,15}$/)||
       !exact(input.reference,/^0x[a-f0-9]{64}$/)||
       !Number.isSafeInteger(input.page)||input.page<1||input.page>1000||
       !Array.isArray(ids)||ids.length>50||new Set(ids).size!==ids.length||
       ids.some(value=>!exact(value,/^[^\x00-\x1f\x7f]{1,160}$/)))deny();
    const target=Object.freeze({...owner,...input});
    const binding=digest({protocol:'imortal-manual-settlement-target-v1',target});
    const requireCurrent=async()=>{
     const {value}=await operation.wait(()=>current.invoke('requireMappingCurrent',owner,binding));
     if(value!==true)deny();
     current.current();
    };
    await requireCurrent();
    const {agentId,accountId,ownerDeviceId,sessionId}=owner;
    const {requestId,planDigest,chainId,reference,page,recordId}=input;
    current.current();
    operation.assertCurrent();
    const observed=JSON.stringify(ids);
    insert.run(agentId,page,recordId,requestId,accountId,ownerDeviceId,sessionId,planDigest,chainId,reference,
     observed,page,observed,recordId,observed);
    if(canonical(read(owner,requestId))!==canonical(target))deny();
    await requireCurrent();
    if(canonical(read(owner,requestId))!==canonical(target))deny();
    operation.assertCurrent();
   }catch{deny();}
   finally{operation.retire();}
  },
 });
}
