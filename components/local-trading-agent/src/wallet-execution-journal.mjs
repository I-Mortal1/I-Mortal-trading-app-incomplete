import {DatabaseSync} from 'node:sqlite';
import {mkdirSync,lstatSync,realpathSync,chmodSync} from 'node:fs';
import {dirname,isAbsolute,resolve} from 'node:path';
import {createManualSettlementTargetRegistry} from './I_Mortal-manual-settlement-target-registry.mjs';
const id=value=>{if(typeof value!=='string'||!/^[A-Za-z0-9_.:-]{1,160}$/.test(value))throw Error('INVALID_EXECUTION_ID');return value;};
const hash=value=>{if(typeof value!=='string'||!/^[a-f0-9]{64}$/.test(value))throw Error('INVALID_EXECUTION_DIGEST');return value;};
export class WalletExecutionJournal{
 #db;#settlementTargets;
 constructor(path,{verifyWindowsPrivateDirectory,settlementMappingAuthority}={}){
  if(!isAbsolute(path))throw Error('PRIVATE_EXECUTION_STORE_REQUIRED');
  const parent=dirname(path);mkdirSync(parent,{recursive:true,mode:0o700});
  if(lstatSync(parent).isSymbolicLink()||realpathSync(parent)!==resolve(parent)||process.platform!=='win32'&&((lstatSync(parent).mode&0o077)||lstatSync(parent).uid!==process.getuid()))throw Error('PRIVATE_EXECUTION_STORE_REQUIRED');
  if(process.platform==='win32'){
   let approved=false;
   try{approved=typeof verifyWindowsPrivateDirectory==='function'&&verifyWindowsPrivateDirectory(parent)===true;}catch{}
   if(!approved)throw Error('PRIVATE_EXECUTION_STORE_REQUIRED');
  }
  try{const file=lstatSync(path);if(!file.isFile()||file.isSymbolicLink()||file.nlink!==1||process.platform!=='win32'&&(file.uid!==process.getuid()||(file.mode&0o077)))throw Error('PRIVATE_EXECUTION_STORE_REQUIRED');}catch(error){if(error.code!=='ENOENT')throw error;}
  this.#db=new DatabaseSync(path);if(process.platform!=='win32')chmodSync(path,0o600);
  this.#db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;
   CREATE TABLE IF NOT EXISTS wallet_executions(request_id TEXT PRIMARY KEY,account TEXT NOT NULL,device TEXT NOT NULL,session TEXT NOT NULL,plan_digest TEXT NOT NULL,state TEXT NOT NULL,chain TEXT NOT NULL,signer TEXT NOT NULL,nonce INTEGER NOT NULL,tx_hash TEXT);
   CREATE UNIQUE INDEX IF NOT EXISTS wallet_nonce_once ON wallet_executions(chain,signer,nonce);
  `);
  if(settlementMappingAuthority!==undefined){
   try{this.#settlementTargets=createManualSettlementTargetRegistry(this.#db,settlementMappingAuthority);}
   catch(error){this.#db.close();throw error;}
  }
 }
 settlementTargets(){
  if(!this.#settlementTargets)throw Error('PROTECTED_MANUAL_SETTLEMENT_MAPPING_REQUIRED');
  return this.#settlementTargets;
 }
 reserve({requestId,caller,planDigest,chainId,signerAddress,nonce}){
  [requestId,caller?.accountId,caller?.ownerDeviceId,caller?.sessionId].forEach(id);hash(planDigest);
  if(!/^[1-9]\d{0,15}$/.test(String(chainId))||!/^0x[\da-fA-F]{40}$/.test(signerAddress)||!Number.isSafeInteger(nonce)||nonce<0)throw Error('INVALID_EXECUTION_RESERVATION');
  try{this.#db.prepare('INSERT INTO wallet_executions VALUES(?,?,?,?,?,?,?,?,?,NULL)').run(requestId,caller.accountId,caller.ownerDeviceId,caller.sessionId,planDigest,'reserved',String(chainId),signerAddress.toLowerCase(),nonce);}catch{throw Error('EXECUTION_ALREADY_RESERVED');}
 }
 read(caller,requestId){[caller?.accountId,caller?.ownerDeviceId,caller?.sessionId,requestId].forEach(id);return this.#db.prepare('SELECT * FROM wallet_executions WHERE request_id=? AND account=? AND device=? AND session=?').get(requestId,caller.accountId,caller.ownerDeviceId,caller.sessionId)??null;}
 transition(caller,requestId,from,to,transactionHash=null){
  const allowed={reserved:['signing'],signing:['signed','uncertain'],signed:['broadcasting','uncertain'],broadcasting:['pending','uncertain'],pending:['confirmed','failed','uncertain'],uncertain:['confirmed','failed']};
  if(!allowed[from]?.includes(to)||transactionHash!==null&&!/^0x[\da-fA-F]{64}$/.test(transactionHash))throw Error('INVALID_EXECUTION_TRANSITION');
  const row=this.read(caller,requestId);if(!row)throw Error('EXECUTION_RESERVATION_REQUIRED');
  if(['signed','broadcasting','pending','confirmed','failed'].includes(to)&&!row.tx_hash&&!transactionHash)throw Error('SIGNED_EXECUTION_HASH_REQUIRED');
  const changed=this.#db.prepare('UPDATE wallet_executions SET state=?,tx_hash=COALESCE(tx_hash,?) WHERE request_id=? AND account=? AND device=? AND session=? AND state=? AND (tx_hash IS NULL OR ? IS NULL OR lower(tx_hash)=lower(?))').run(to,transactionHash,requestId,caller.accountId,caller.ownerDeviceId,caller.sessionId,from,transactionHash,transactionHash);
  if(changed.changes!==1)throw Error('INVALID_EXECUTION_TRANSITION');
 }
 close(){this.#db.close();}
}
