import {I_MortalJournalReservation,I_MortalJournalOutcome,I_MortalJournalReconciliation} from './journal-reservation.mjs';
import { DatabaseSync } from 'node:sqlite';
import {createHash} from 'node:crypto';
import {canonical,digest} from './I_Mortal-public-canonical.mjs';
export {canonical,digest};
import { mkdirSync,lstatSync,realpathSync,openSync,closeSync } from 'node:fs';
import { dirname,isAbsolute } from 'node:path';
import {leaseWindowsPrivatePath} from './windows-private-store.mjs';
import {requirePrivatePosixAncestor} from './private-store-ancestor-policy.mjs';
import {requireSafeExistingStoreParents} from './private-store-parent-preflight.mjs';
const id=value=>{if(typeof value!=='string'||!/^[A-Za-z0-9_.:-]{1,160}$/.test(value))throw new Error('INVALID_STORAGE_ID');return value;};
// Local native composition only. Store outside webroot, backups and synced folders.
export class TradingStore {
 #db;#leases=[];
 constructor(path){
  try{
  if(!isAbsolute(path))throw new Error('ABSOLUTE_PRIVATE_STORE_PATH_REQUIRED');
  const parent=dirname(path);requireSafeExistingStoreParents(parent);mkdirSync(parent,{recursive:true,mode:0o700});
  const directory=lstatSync(parent);
  if(directory.isSymbolicLink()||!directory.isDirectory()||process.platform!=='win32'&&
      ((directory.mode&0o077)||directory.uid!==process.getuid()||realpathSync(parent)!==parent))
   throw new Error('PRIVATE_STORE_DIRECTORY_REQUIRED');
  if(process.platform!=='win32'){
   const uid=process.getuid();let ancestor=dirname(parent);
   for(;;){
    const metadata=lstatSync(ancestor);
    requirePrivatePosixAncestor(metadata.mode,metadata.uid,uid);
    const next=dirname(ancestor);if(next===ancestor)break;ancestor=next;
   }
  }
  if(process.platform==='win32')this.#leases.push(leaseWindowsPrivatePath(parent,true));
  // Reject orphan sidecars before creating a database; never repair on denial.
  for(const suffix of ['-wal','-shm','-journal']){
   let sidecar;try{sidecar=lstatSync(path+suffix);}catch(error){if(error.code==='ENOENT')continue;throw error;}
   if(sidecar.isSymbolicLink()||!sidecar.isFile()||sidecar.nlink!==1||process.platform!=='win32'&&
       ((sidecar.mode&0o077)||sidecar.uid!==process.getuid()))throw new Error('PRIVATE_STORE_FILE_REQUIRED');
   if(process.platform==='win32')this.#leases.push(leaseWindowsPrivatePath(path+suffix,false));
  }
  // Never follow a supplied symlink or chmod an existing shared/hard-linked file.
  let descriptor;
  try{descriptor=openSync(path,'wx',0o600);}catch(error){if(error.code!=='EEXIST')throw error;}
  finally{if(descriptor!==undefined)closeSync(descriptor);}
  const file=lstatSync(path);
  if(file.isSymbolicLink()||!file.isFile()||file.nlink!==1||process.platform!=='win32'&&
      ((file.mode&0o077)||file.uid!==process.getuid()))throw new Error('PRIVATE_STORE_FILE_REQUIRED');
  if(process.platform==='win32')this.#leases.push(leaseWindowsPrivatePath(path,false));
  this.#db=new DatabaseSync(path);this.#db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;
 CREATE TABLE IF NOT EXISTS bankr_club_checkouts(id TEXT PRIMARY KEY,account TEXT NOT NULL,device TEXT NOT NULL,bankr_wallet TEXT NOT NULL,status TEXT NOT NULL,version INTEGER NOT NULL,details TEXT NOT NULL);
 CREATE UNIQUE INDEX IF NOT EXISTS bankr_club_one_active_wallet ON bankr_club_checkouts(bankr_wallet) WHERE status NOT IN ('confirmed','cancelled');
 CREATE TABLE IF NOT EXISTS bankr_credit_topups(id TEXT PRIMARY KEY,account TEXT NOT NULL,device TEXT NOT NULL,status TEXT NOT NULL,version INTEGER NOT NULL,details TEXT NOT NULL);
 CREATE UNIQUE INDEX IF NOT EXISTS bankr_credit_one_active ON bankr_credit_topups(account,device) WHERE status NOT IN ('confirmed','cancelled','rejected');
 CREATE TABLE IF NOT EXISTS inference_signers(provider TEXT NOT NULL,address TEXT NOT NULL,fingerprint TEXT NOT NULL,account TEXT NOT NULL,device TEXT NOT NULL,PRIMARY KEY(provider,account,device),UNIQUE(provider,address),UNIQUE(provider,fingerprint));
 CREATE TABLE IF NOT EXISTS inference_accounts(account TEXT NOT NULL,device TEXT NOT NULL,provider TEXT NOT NULL,status TEXT NOT NULL,attempt TEXT NOT NULL,credential_ref TEXT,account_kind TEXT NOT NULL,PRIMARY KEY(account,device,provider));
 CREATE TABLE IF NOT EXISTS bankr_accounts(account TEXT NOT NULL,device TEXT NOT NULL,status TEXT NOT NULL,attempt TEXT NOT NULL,credential_ref TEXT,PRIMARY KEY(account,device));
 CREATE TABLE IF NOT EXISTS approved_sessions(account TEXT NOT NULL,device TEXT NOT NULL,agent TEXT NOT NULL,venue TEXT NOT NULL,network TEXT NOT NULL,grant_json TEXT NOT NULL,PRIMARY KEY(account,device,agent,venue,network));
 CREATE TABLE IF NOT EXISTS trading_devices(account TEXT NOT NULL,device TEXT NOT NULL,fingerprint TEXT NOT NULL,PRIMARY KEY(account,device));
 CREATE TABLE IF NOT EXISTS bindings(ref TEXT PRIMARY KEY,account TEXT NOT NULL,venue TEXT NOT NULL,device TEXT NOT NULL,hash TEXT NOT NULL,encrypted TEXT NOT NULL,revoked INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS signed_grants(id TEXT PRIMARY KEY,hash TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS revoked_grants(id TEXT PRIMARY KEY);
 CREATE TABLE IF NOT EXISTS budgets(grant_id TEXT PRIMARY KEY,account TEXT NOT NULL,maximum TEXT NOT NULL,total TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS I_Mortal_cancel_observations(account TEXT NOT NULL,grant_id TEXT NOT NULL,provider_id TEXT NOT NULL,outcome TEXT NOT NULL,observed_at INTEGER NOT NULL,PRIMARY KEY(account,grant_id,provider_id));
 CREATE TABLE IF NOT EXISTS I_Mortal_cancel_reservations(account TEXT NOT NULL,grant_id TEXT NOT NULL,provider_id TEXT NOT NULL,created_at INTEGER NOT NULL,PRIMARY KEY(account,grant_id,provider_id));
 CREATE TABLE IF NOT EXISTS reconciliations(grant_id TEXT NOT NULL,provider_id TEXT NOT NULL,status TEXT NOT NULL,observed_at INTEGER NOT NULL,PRIMARY KEY(grant_id,provider_id));
 CREATE TABLE IF NOT EXISTS transaction_activity(account TEXT NOT NULL,device TEXT NOT NULL,id TEXT NOT NULL,created_at INTEGER NOT NULL,encrypted TEXT NOT NULL,PRIMARY KEY(account,device,id));
 CREATE TABLE IF NOT EXISTS intents(grant_id TEXT NOT NULL,intent_id TEXT NOT NULL,account TEXT NOT NULL,amount TEXT NOT NULL,status TEXT NOT NULL,provider_id TEXT,PRIMARY KEY(grant_id,intent_id));
 CREATE INDEX IF NOT EXISTS I_Mortal_intents_provider_scope ON intents(account,grant_id,provider_id) WHERE provider_id IS NOT NULL;
 CREATE INDEX IF NOT EXISTS I_Mortal_intents_monitor_scope ON intents(account,grant_id,intent_id) WHERE provider_id IS NOT NULL AND status IN ('submitted','uncertain');`);
  }catch(error){try{this.#db?.close();}finally{for(const lease of this.#leases.reverse())lease.close();this.#leases=[];}throw error;}
 }
 activityGet(account,device,key){return this.#db.prepare('SELECT encrypted FROM transaction_activity WHERE account=? AND device=? AND id=?').get(id(account),id(device),id(key))?.encrypted??null;}
 activityPut(account,device,key,createdAt,encrypted){this.#db.prepare('INSERT INTO transaction_activity VALUES(?,?,?,?,?) ON CONFLICT(account,device,id) DO UPDATE SET encrypted=excluded.encrypted').run(id(account),id(device),id(key),createdAt,encrypted);}
 activityPage(account,device,page){return this.#db.prepare('SELECT id,encrypted FROM transaction_activity WHERE account=? AND device=? ORDER BY created_at DESC,id LIMIT 51 OFFSET ?').all(id(account),id(device),(page-1)*50);}
 creditTopup(caller,topupId){const row=this.#db.prepare('SELECT * FROM bankr_credit_topups WHERE id=? AND account=? AND device=?').get(id(topupId),id(caller.accountId),id(caller.ownerDeviceId));return row?{...JSON.parse(row.details),id:row.id,status:row.status,version:row.version}:null;}
 activeCreditTopup(caller){const row=this.#db.prepare("SELECT id FROM bankr_credit_topups WHERE account=? AND device=? AND status NOT IN ('confirmed','cancelled','rejected') LIMIT 1").get(id(caller.accountId),id(caller.ownerDeviceId));return row?this.creditTopup(caller,row.id):null;}
 createCreditTopup(caller,row){try{this.#db.prepare("INSERT INTO bankr_credit_topups VALUES(?,?,?,'reviewed',0,?)").run(id(row.id),id(caller.accountId),id(caller.ownerDeviceId),canonical(row));}catch{throw Error('BANKR_CREDIT_TOPUP_ACTIVE');}return this.creditTopup(caller,row.id);}
 updateCreditTopup(caller,old,status,changes={}){const details={...old,...changes};delete details.version;delete details.status;const result=this.#db.prepare('UPDATE bankr_credit_topups SET status=?,version=version+1,details=? WHERE id=? AND account=? AND device=? AND status=? AND version=?').run(id(status),canonical(details),id(old.id),id(caller.accountId),id(caller.ownerDeviceId),old.status,old.version);if(result.changes!==1)throw Error('BANKR_CREDIT_TOPUP_ACTIVE');return this.creditTopup(caller,old.id);}
 creditHistory(caller){return this.#db.prepare('SELECT id FROM bankr_credit_topups WHERE account=? AND device=? ORDER BY rowid DESC LIMIT 25').all(id(caller.accountId),id(caller.ownerDeviceId)).map(r=>this.creditTopup(caller,r.id));}
 bindInferenceSigner(caller,provider,{address,publicKeyFingerprint}){
  if(!/^0x[0-9a-fA-F]{40}$/.test(address)||!/^[a-f0-9]{64}$/i.test(publicKeyFingerprint))throw Error('INFERENCE_ACCOUNT_SIGNER_REQUIRED');
  address=address.toLowerCase();publicKeyFingerprint=publicKeyFingerprint.toLowerCase();
  const current=this.#db.prepare('SELECT address,fingerprint FROM inference_signers WHERE provider=? AND account=? AND device=?').get(id(provider),id(caller.accountId),id(caller.ownerDeviceId));
  if(current){if(current.address!==address||current.fingerprint!==publicKeyFingerprint)throw Error('INFERENCE_ACCOUNT_SIGNER_REQUIRED');return;}
  try{this.#db.prepare('INSERT INTO inference_signers VALUES(?,?,?,?,?)').run(id(provider),address,publicKeyFingerprint,id(caller.accountId),id(caller.ownerDeviceId));}
  catch{throw Error('INFERENCE_ACCOUNT_SIGNER_REQUIRED');}
 }
 inferenceAccount(caller,provider){return this.#db.prepare('SELECT status,attempt,credential_ref,account_kind FROM inference_accounts WHERE account=? AND device=? AND provider=?').get(id(caller.accountId),id(caller.ownerDeviceId),id(provider))??null;}
 reserveInferenceAccount(caller,provider,attempt,kind){
  this.#db.exec('BEGIN IMMEDIATE');try{
   const row=this.inferenceAccount(caller,provider);
   if(row&&row.status!=='disconnected')throw Error('INFERENCE_ACCOUNT_RECONCILIATION_REQUIRED');
   if(row)this.#db.prepare("UPDATE inference_accounts SET status='reserved',attempt=?,credential_ref=NULL,account_kind=? WHERE account=? AND device=? AND provider=?").run(id(attempt),id(kind),id(caller.accountId),id(caller.ownerDeviceId),id(provider));
   else this.#db.prepare("INSERT INTO inference_accounts VALUES(?,?,?,'reserved',?,NULL,?)").run(id(caller.accountId),id(caller.ownerDeviceId),id(provider),id(attempt),id(kind));
   this.#db.exec('COMMIT');
  }catch(e){this.#db.exec('ROLLBACK');throw e;}
 }
 saveInferenceAccount(caller,provider,attempt,ref,verified){const result=this.#db.prepare("UPDATE inference_accounts SET status=?,credential_ref=? WHERE account=? AND device=? AND provider=? AND attempt=? AND status='reserved'").run(verified?'connected':'verification-required',id(ref),id(caller.accountId),id(caller.ownerDeviceId),id(provider),id(attempt));if(result.changes!==1)throw Error('INFERENCE_ACCOUNT_RECONCILIATION_REQUIRED');}
 uncertainInferenceAccount(caller,provider,attempt){this.#db.prepare("UPDATE inference_accounts SET status='uncertain' WHERE account=? AND device=? AND provider=? AND attempt=? AND status='reserved'").run(id(caller.accountId),id(caller.ownerDeviceId),id(provider),id(attempt));}
 disconnectInferenceAccount(caller,provider){
  this.#db.exec('BEGIN IMMEDIATE');try{
   const row=this.inferenceAccount(caller,provider);
   if(row&&!['connected','verification-required','disconnected'].includes(row.status))throw Error('INFERENCE_ACCOUNT_RECONCILIATION_REQUIRED');
   if(row?.credential_ref)this.revokeBinding(caller.accountId,row.credential_ref);
   this.#db.prepare("UPDATE inference_accounts SET status='disconnected',credential_ref=NULL WHERE account=? AND device=? AND provider=?").run(id(caller.accountId),id(caller.ownerDeviceId),id(provider));
   this.#db.exec('COMMIT');
  }catch(e){this.#db.exec('ROLLBACK');throw e;}
 }
 bankrAccount(caller){return this.#db.prepare('SELECT status,attempt,credential_ref FROM bankr_accounts WHERE account=? AND device=?').get(id(caller.accountId),id(caller.ownerDeviceId))??null;}
 clubCheckout(caller,checkoutId){const row=this.#db.prepare('SELECT * FROM bankr_club_checkouts WHERE id=? AND account=? AND device=?').get(id(checkoutId),id(caller.accountId),id(caller.ownerDeviceId));return row?{...JSON.parse(row.details),id:row.id,status:row.status,version:row.version}:null;}
 activeClubCheckout(caller){const row=this.#db.prepare("SELECT id FROM bankr_club_checkouts WHERE account=? AND device=? AND status NOT IN ('confirmed','cancelled') LIMIT 1").get(id(caller.accountId),id(caller.ownerDeviceId));return row?this.clubCheckout(caller,row.id):null;}
 createClubCheckout(caller,checkout){try{this.#db.prepare('INSERT INTO bankr_club_checkouts VALUES(?,?,?,?,?,?,?)').run(id(checkout.id),id(caller.accountId),id(caller.ownerDeviceId),checkout.wallet.toLowerCase(),'prepared',0,canonical(checkout));}catch{throw Error('BANKR_CLUB_CHECKOUT_ACTIVE');}return this.clubCheckout(caller,checkout.id);}
 updateClubCheckout(caller,old,status,changes={}){const details={...old,...changes};delete details.version;delete details.status;const result=this.#db.prepare('UPDATE bankr_club_checkouts SET status=?,version=version+1,details=? WHERE id=? AND account=? AND device=? AND version=? AND status=?').run(id(status),canonical(details),id(old.id),id(caller.accountId),id(caller.ownerDeviceId),old.version,old.status);if(result.changes!==1)throw Error('BANKR_CLUB_CHECKOUT_ACTIVE');return this.clubCheckout(caller,old.id);}
 clubHistory(caller){return this.#db.prepare('SELECT id FROM bankr_club_checkouts WHERE account=? AND device=? ORDER BY rowid DESC LIMIT 50').all(id(caller.accountId),id(caller.ownerDeviceId)).map(row=>this.clubCheckout(caller,row.id));}
 reserveBankrAccount(caller,attempt){const result=this.#db.prepare("INSERT OR IGNORE INTO bankr_accounts VALUES(?,?,'mint-pending',?,NULL)").run(id(caller.accountId),id(caller.ownerDeviceId),id(attempt));if(result.changes!==1)throw Error('BANKR_ACCOUNT_RECONCILIATION_REQUIRED');}
 saveBankrAccount(caller,attempt,ref,verified){const result=this.#db.prepare('UPDATE bankr_accounts SET credential_ref=?,status=? WHERE account=? AND device=? AND attempt=? AND status=?').run(id(ref),verified?'connected':'scope-verification-required',id(caller.accountId),id(caller.ownerDeviceId),id(attempt),'mint-pending');if(result.changes!==1)throw Error('BANKR_ACCOUNT_RECONCILIATION_REQUIRED');}
 cancelBankrReservation(caller,attempt){this.#db.prepare("DELETE FROM bankr_accounts WHERE account=? AND device=? AND attempt=? AND status='mint-pending'").run(id(caller.accountId),id(caller.ownerDeviceId),id(attempt));}
 saveApprovedSession(grant){this.#db.prepare('INSERT INTO approved_sessions VALUES(?,?,?,?,?,?) ON CONFLICT(account,device,agent,venue,network) DO UPDATE SET grant_json=excluded.grant_json').run(grant.accountId,grant.ownerDeviceId,grant.agentId,grant.exchangeId,grant.network,canonical(grant));}
 approvedGrantById(grantId){const row=this.#db.prepare("SELECT grant_json FROM approved_sessions WHERE json_extract(grant_json,'$.id')=?").get(id(grantId));return row?JSON.parse(row.grant_json):null;}
 approvedSession(caller,venue,network){const row=this.#db.prepare('SELECT grant_json FROM approved_sessions WHERE account=? AND device=? AND agent=? AND venue=? AND network=?').get(caller.accountId,caller.ownerDeviceId,caller.agentId,venue,network);return row?JSON.parse(row.grant_json):null;}
 registerTradingDevice(account,device,fingerprint){id(account);id(device);if(!/^[a-f0-9]{64}$/.test(fingerprint))throw new Error('INVALID_DEVICE_FINGERPRINT');this.#db.prepare('INSERT OR IGNORE INTO trading_devices VALUES(?,?,?)').run(account,device,fingerprint);if(this.#db.prepare('SELECT fingerprint FROM trading_devices WHERE account=? AND device=?').get(account,device).fingerprint!==fingerprint)throw new Error('DEVICE_KEY_REPLACEMENT_REQUIRES_RECOVERY');}
 putBinding(binding){this.#db.prepare('INSERT INTO bindings(ref,account,venue,device,hash,encrypted) VALUES(?,?,?,?,?,?)').run(binding.ref,binding.accountId,binding.exchangeId,binding.ownerDeviceId,binding.hash,binding.encrypted);}
 binding(account,ref,venue){return this.#db.prepare('SELECT * FROM bindings WHERE ref=? AND account=? AND venue=? AND revoked=0').get(id(ref),id(account),id(venue));}
 revokeBinding(account,ref){this.#db.prepare('UPDATE bindings SET revoked=1 WHERE account=? AND ref=?').run(id(account),id(ref));}
 bindGrant(grant){const hash=digest(grant);this.#db.prepare('INSERT OR IGNORE INTO signed_grants VALUES(?,?)').run(id(grant.id),hash);return this.#db.prepare('SELECT hash FROM signed_grants WHERE id=?').get(grant.id).hash===hash;}
 revokeGrant(grant){
  const grantId=id(grant);
  this.#db.prepare('INSERT OR IGNORE INTO revoked_grants(id) VALUES(?)').run(grantId);
  const record=this.#db.prepare('SELECT id FROM revoked_grants WHERE id=?').get(grantId);
  if(!record||record.id!==grantId)throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
 }
 isRevoked(grant){return !!this.#db.prepare('SELECT id FROM revoked_grants WHERE id=?').get(id(grant));}
 async reserve(request){
  const {accountId,grantId,intentId,notional,maximum}=I_MortalJournalReservation(request);
  this.#db.exec('BEGIN IMMEDIATE');try{
   if(this.isRevoked(grantId))throw new Error('TRADING_GRANT_REVOKED');
   const budget=this.#db.prepare('SELECT * FROM budgets WHERE grant_id=?').get(grantId);
   if(budget&&(budget.account!==accountId||budget.maximum!==maximum))throw new Error('GRANT_BUDGET_BINDING_MISMATCH');
   if(this.#db.prepare('SELECT 1 FROM intents WHERE grant_id=? AND intent_id=?').get(grantId,intentId))throw new Error('DUPLICATE_INTENT');
   const total=BigInt(budget?.total??'0')+BigInt(notional);if(total>BigInt(maximum))throw new Error('TOTAL_BUDGET_EXCEEDED');
   this.#db.prepare('INSERT INTO budgets VALUES(?,?,?,?) ON CONFLICT(grant_id) DO UPDATE SET total=excluded.total').run(grantId,accountId,maximum,total.toString());
   this.#db.prepare('INSERT INTO intents VALUES(?,?,?,?,?,?)').run(grantId,intentId,accountId,notional,'reserved',null);this.#db.exec('COMMIT');
  }catch(error){this.#db.exec('ROLLBACK');throw error;}
 }
 async record(grantId,intentId,status,providerId){I_MortalJournalOutcome(grantId,intentId,status,providerId);const result=this.#db.prepare("UPDATE intents SET status=?,provider_id=? WHERE grant_id=? AND intent_id=? AND status='reserved'").run(status,providerId,id(grantId),id(intentId));if(result.changes!==1)throw new Error('INVALID_EXECUTION_TRANSITION');}
 intents(account,grant){return this.#db.prepare('SELECT intent_id AS intentId,amount,status,provider_id AS providerId FROM intents WHERE account=? AND grant_id=?').all(id(account),id(grant));}
 async recordCancellation(account,grant,providerId,outcome){
  I_MortalJournalReconciliation(account,grant,providerId,'open');
  if(outcome!=='acknowledged'&&outcome!=='uncertain')throw Error('CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
  const result=this.#db.prepare(`INSERT INTO I_Mortal_cancel_observations(account,grant_id,provider_id,outcome,observed_at)
   SELECT ?,?,?,?,? WHERE EXISTS(SELECT 1 FROM I_Mortal_cancel_reservations WHERE account=? AND grant_id=? AND provider_id=?)
   ON CONFLICT(account,grant_id,provider_id) DO UPDATE SET
   outcome=CASE WHEN I_Mortal_cancel_observations.outcome='acknowledged' THEN I_Mortal_cancel_observations.outcome ELSE excluded.outcome END,
   observed_at=CASE WHEN I_Mortal_cancel_observations.outcome='acknowledged' THEN I_Mortal_cancel_observations.observed_at ELSE excluded.observed_at END`).run(account,grant,providerId,outcome,Date.now(),account,grant,providerId);
  if(result.changes!==1)throw Error('CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
 }
 cancellationObservation(account,grant,providerId){
  I_MortalJournalReconciliation(account,grant,providerId,'open');
  const row=this.#db.prepare('SELECT outcome,observed_at AS observedAt FROM I_Mortal_cancel_observations WHERE account=? AND grant_id=? AND provider_id=?').get(account,grant,providerId);
  return row?Object.freeze({outcome:row.outcome,observedAt:row.observedAt}):null;
 }
 async reserveCancellation(account,grant,providerId){
  I_MortalJournalReconciliation(account,grant,providerId,'open');
  const result=this.#db.prepare(`INSERT INTO I_Mortal_cancel_reservations(account,grant_id,provider_id,created_at)
   SELECT ?,?,?,? WHERE EXISTS(SELECT 1 FROM intents WHERE account=? AND grant_id=? AND provider_id=? AND status IN ('submitted','uncertain'))
   AND NOT EXISTS(SELECT 1 FROM reconciliations WHERE grant_id=? AND provider_id=? AND status<>'open')
   ON CONFLICT(account,grant_id,provider_id) DO NOTHING`).run(account,grant,providerId,Date.now(),account,grant,providerId,grant,providerId);
  if(result.changes!==1)throw Error('CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED');
 }
 hasOrder(account,grant,providerId){I_MortalJournalReconciliation(account,grant,providerId,'open');return !!this.#db.prepare('SELECT 1 FROM intents WHERE account=? AND grant_id=? AND provider_id=? LIMIT 1').get(account,grant,providerId);}
 intentPage(account,grant,after=''){
  I_MortalJournalReconciliation(account,grant,'page','open');
  if(after!=='')I_MortalJournalReconciliation(account,grant,after,'open');
  const rows=this.#db.prepare("SELECT intent_id AS intentId,provider_id AS providerId,status FROM intents WHERE account=? AND grant_id=? AND intent_id>? AND provider_id IS NOT NULL AND status IN ('submitted','uncertain') ORDER BY intent_id LIMIT 6").all(account,grant,after);
  const more=rows.length>5,selected=rows.slice(0,5);
  return {rows:selected,nextCursor:more?selected.at(-1).intentId:''};
 }
 reconcile(account,grant,providerId,status){
  I_MortalJournalReconciliation(account,grant,providerId,status);
  const result=this.#db.prepare(`INSERT INTO reconciliations(grant_id,provider_id,status,observed_at)
   SELECT ?,?,?,? WHERE EXISTS(SELECT 1 FROM intents WHERE account=? AND grant_id=? AND provider_id=?)
   ON CONFLICT(grant_id,provider_id) DO UPDATE SET status=excluded.status,observed_at=excluded.observed_at
   WHERE reconciliations.status='open' OR reconciliations.status=excluded.status`).run(grant,providerId,status,Date.now(),account,grant,providerId);
  if(result.changes!==1)throw Error('INVALID_ORDER_RECONCILIATION');
  return {providerId,status};
 }

 close(){try{this.#db.close();}finally{for(const lease of this.#leases.reverse())lease.close();this.#leases=[];}}
}
// The platform obtains this *separate credential encryption key* from its native
// hardware-protected store. This API never accepts the wallet owner's private key.
// I_Mortal trusted store ingress only. Never return this snapshot to a harness.
// Retired ordinary-app credential store. No raw-key or decrypt fallback.
export class EncryptedCredentialStore {
 constructor(options){throw Error('PROTECTED_CREDENTIAL_STORAGE_REQUIRED');}
}
