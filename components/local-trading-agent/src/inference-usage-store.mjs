import {DatabaseSync} from 'node:sqlite';
import {createHmac,createCipheriv,createDecipheriv,randomBytes,hkdfSync,timingSafeEqual} from 'node:crypto';
import {mkdirSync,lstatSync,realpathSync,openSync,closeSync} from 'node:fs';
import {dirname,isAbsolute,resolve} from 'node:path';
import {leaseWindowsPrivatePath} from './windows-private-store.mjs';
import {requirePrivatePosixAncestor} from './private-store-ancestor-policy.mjs';
import {requireSafeExistingStoreParents} from './private-store-parent-preflight.mjs';
const fail=code=>{throw Error(code);};
const valid=x=>Number.isSafeInteger(x)&&x>=0;
// Separate encrypted native metering database. storageKey must be an independent
// protected storage key, never the device authentication or wallet signing key.
// This journal tracks measured usage/cost, not external sales or payout balances.
export class InferenceUsageStore {
 #db;#key;#identityKey;#leases=[];
 constructor({path,storageKey}){
  try{
  if(!isAbsolute(path)||resolve(path)!==path||!Buffer.isBuffer(storageKey)||storageKey.length!==32)fail('PRIVATE_INFERENCE_STORE_REQUIRED');
  const parent=dirname(path);requireSafeExistingStoreParents(parent);mkdirSync(parent,{recursive:true,mode:0o700});
  const check=(name,directory)=>{
   const meta=lstatSync(name);
   if(meta.isSymbolicLink()||(directory?!meta.isDirectory():!meta.isFile()||meta.nlink!==1))fail('PRIVATE_INFERENCE_STORE_REQUIRED');
   if(process.platform==='win32')this.#leases.push(leaseWindowsPrivatePath(name,directory));
   else if(typeof process.getuid!=='function'||meta.uid!==process.getuid()||(meta.mode&0o077)||realpathSync(name)!==name)fail('PRIVATE_INFERENCE_STORE_REQUIRED');
  };
  check(parent,true);
  if(process.platform!=='win32'){
   const uid=process.getuid();let ancestor=dirname(parent);
   for(;;){
    const metadata=lstatSync(ancestor);
    requirePrivatePosixAncestor(metadata.mode,metadata.uid,uid);
    const next=dirname(ancestor);if(next===ancestor)break;ancestor=next;
   }
  }
  // Reject orphan sidecars before creating a database or deriving record keys.
  for(const suffix of ['-wal','-shm','-journal']){try{lstatSync(path+suffix);}catch(error){if(error.code==='ENOENT')continue;throw error;}check(path+suffix,false);}
  let descriptor;try{descriptor=openSync(path,'wx',0o600);}catch(error){if(error.code!=='EEXIST')throw error;}finally{if(descriptor!==undefined)closeSync(descriptor);}
  check(path,false);
  // Derive independent record/index keys only after private paths are accepted.
  this.#key=Buffer.from(hkdfSync('sha256',storageKey,'I-Mortal/inference-meter/v1','response-encryption',32));this.#identityKey=Buffer.from(hkdfSync('sha256',storageKey,'I-Mortal/inference-meter/v1','identity-tags',32));this.#db=new DatabaseSync(path);
  this.#db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;
   CREATE TABLE IF NOT EXISTS inference_publications(id TEXT PRIMARY KEY,request_id TEXT NOT NULL UNIQUE,digest TEXT NOT NULL,status TEXT NOT NULL,offer TEXT);
   CREATE TABLE IF NOT EXISTS inference_metadata(name TEXT PRIMARY KEY,value TEXT NOT NULL);
   CREATE TABLE IF NOT EXISTS inference_days(service TEXT NOT NULL,day INTEGER NOT NULL,reserved INTEGER NOT NULL DEFAULT 0,used INTEGER NOT NULL DEFAULT 0,requests INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(service,day));
   CREATE TABLE IF NOT EXISTS inference_requests(id TEXT PRIMARY KEY,service TEXT NOT NULL,day INTEGER NOT NULL,hash TEXT NOT NULL,maximum INTEGER NOT NULL,actual INTEGER,status TEXT NOT NULL,response TEXT);`);
   this.#transaction(()=>{
    const expected=this.#tag(['storage-key-check','v1']);
    const existing=this.#db.prepare("SELECT value FROM inference_metadata WHERE name='key-check'").get();
    if(existing){const actual=Buffer.from(existing.value,'hex'),wanted=Buffer.from(expected,'hex');if(actual.length!==wanted.length||!timingSafeEqual(actual,wanted))fail('INFERENCE_STORAGE_KEY_MISMATCH');}
    else {if(this.#db.prepare('SELECT count(*) AS n FROM inference_requests').get().n!==0||this.#db.prepare('SELECT count(*) AS n FROM inference_publications').get().n!==0)fail('INFERENCE_STORAGE_KEY_MISMATCH');this.#db.prepare("INSERT INTO inference_metadata VALUES('key-check',?)").run(expected);}
   });
  }catch(error){try{this.close();}catch{}if(error?.message==='INFERENCE_STORAGE_KEY_MISMATCH')throw error;fail('PRIVATE_INFERENCE_STORE_REQUIRED');}
 }
 #tag(value){return createHmac('sha256',this.#identityKey).update(JSON.stringify(value)).digest('hex');}
 #identity(r){for(const k of ['ownerAccountId','buyerId','serviceId','requestId'])if(typeof r[k]!=='string'||!r[k]||r[k].length>160)fail('INVALID_INFERENCE_USAGE_ID');return this.#tag(['request',r.ownerAccountId,r.buyerId,r.serviceId,r.requestId]);}
 #transaction(operation){this.#db.exec('BEGIN IMMEDIATE');try{const value=operation();this.#db.exec('COMMIT');return value;}catch(e){this.#db.exec('ROLLBACK');throw e;}}
 #encrypt(id,value){const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',this.#key,iv);cipher.setAAD(Buffer.from(id));const plain=Buffer.from(JSON.stringify(value));try{if(plain.length>131072)fail('INFERENCE_RESPONSE_TOO_LARGE');const data=Buffer.concat([cipher.update(plain),cipher.final()]);return JSON.stringify({iv:iv.toString('base64'),data:data.toString('base64'),tag:cipher.getAuthTag().toString('base64')});}finally{plain.fill(0);}}
 #decrypt(id,raw){let plain;try{const e=JSON.parse(raw),decipher=createDecipheriv('aes-256-gcm',this.#key,Buffer.from(e.iv,'base64'));decipher.setAAD(Buffer.from(id));decipher.setAuthTag(Buffer.from(e.tag,'base64'));plain=Buffer.concat([decipher.update(Buffer.from(e.data,'base64')),decipher.final()]);return JSON.parse(plain.toString());}catch{fail('INFERENCE_USAGE_INTEGRITY_FAILURE');}finally{plain?.fill(0);}}
 reserve(r){
  const id=this.#identity(r),service=this.#tag(['service',r.ownerAccountId,r.serviceId]);
  if(!/^[a-f0-9]{64}$/.test(r.requestHash??'')||!valid(r.now)||!valid(r.maxCostMicrousd)||r.maxCostMicrousd>10000000000||!valid(r.dailyCostLimitMicrousd)||r.dailyCostLimitMicrousd>10000000000||!valid(r.maxRequestsPerDay)||r.maxRequestsPerDay>1000000||r.maxRequestsPerDay<1||!valid(r.maxConcurrentRequests)||r.maxConcurrentRequests<1||r.maxConcurrentRequests>32)fail('INVALID_INFERENCE_USAGE_RESERVATION');
  const day=Math.floor(r.now/86400000);
  return this.#transaction(()=>{
   const prior=this.#db.prepare('SELECT * FROM inference_requests WHERE id=?').get(id);
   if(prior){if(prior.hash!==r.requestHash)fail('INFERENCE_REQUEST_CONFLICT');if(prior.status==='completed')return {status:'completed',response:this.#decrypt(id,prior.response)};fail('INFERENCE_REQUEST_PENDING_OR_UNCERTAIN');}
   this.#db.prepare('INSERT OR IGNORE INTO inference_days(service,day) VALUES(?,?)').run(service,day);
   const bucket=this.#db.prepare('SELECT * FROM inference_days WHERE service=? AND day=?').get(service,day);
   const active=this.#db.prepare("SELECT count(*) AS n FROM inference_requests WHERE service=? AND status IN ('reserved','uncertain')").get(service).n;
   if(active>=r.maxConcurrentRequests)fail('INFERENCE_CONCURRENT_LIMIT');
   if(bucket.reserved+bucket.used+r.maxCostMicrousd>r.dailyCostLimitMicrousd||bucket.requests>=r.maxRequestsPerDay)fail('INFERENCE_DAILY_LIMIT');
   this.#db.prepare('UPDATE inference_days SET reserved=reserved+?,requests=requests+1 WHERE service=? AND day=?').run(r.maxCostMicrousd,service,day);
   this.#db.prepare('INSERT INTO inference_requests(id,service,day,hash,maximum,status) VALUES(?,?,?,?,?,?)').run(id,service,day,r.requestHash,r.maxCostMicrousd,'reserved');
   return {status:'reserved'};
  });
 }
 complete(r){const id=this.#identity(r);return this.#transaction(()=>{
  const prior=this.#db.prepare('SELECT * FROM inference_requests WHERE id=?').get(id);
  if(!prior||prior.status!=='reserved'||!valid(r.actualCostMicrousd)||r.actualCostMicrousd>prior.maximum)fail('INFERENCE_USAGE_SETTLEMENT_CONFLICT');
  const encrypted=this.#encrypt(id,r.response);
  this.#db.prepare('UPDATE inference_requests SET actual=?,status=?,response=? WHERE id=?').run(r.actualCostMicrousd,'completed',encrypted,id);
  this.#db.prepare('UPDATE inference_days SET reserved=reserved-?,used=used+? WHERE service=? AND day=?').run(prior.maximum,r.actualCostMicrousd,prior.service,prior.day);
 });}
 uncertain(r){const id=this.#identity(r);this.#db.prepare("UPDATE inference_requests SET status='uncertain' WHERE id=? AND status='reserved'").run(id);}
 cancel(r){const id=this.#identity(r);this.#transaction(()=>{const row=this.#db.prepare('SELECT * FROM inference_requests WHERE id=?').get(id);if(row?.status==='reserved'){this.#db.prepare("UPDATE inference_requests SET status='cancelled' WHERE id=?").run(id);this.#db.prepare('UPDATE inference_days SET reserved=reserved-? WHERE service=? AND day=?').run(row.maximum,row.service,row.day);}});}
 // Publication outcome is separate from usage, sales and payments. Native
 // adapters receive this narrow outbox; it does not expose model responses.
 publicationOutbox(){
  const identity=r=>{
   if(typeof r.accountId!=='string'||!r.accountId||typeof r.ref!=='string'||!r.ref||!/^[a-f0-9]{64}$/.test(r.digest??''))fail('INVALID_PUBLICATION_RECORD');
   return this.#tag(['publication',r.accountId,'surplus',r.ref]);
  };
  return Object.freeze({
   reserve:r=>this.#transaction(()=>{
    const id=identity(r);
    if(r.providerId!=='surplus'||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(r.idempotencyKey??''))fail('INVALID_PUBLICATION_RECORD');
    const existing=this.#db.prepare('SELECT * FROM inference_publications WHERE id=?').get(id);
    if(existing){if(existing.digest!==r.digest)fail('PUBLICATION_REQUEST_CONFLICT');return existing.status==='published'?{status:'published',offerId:this.#decrypt(id,existing.offer).offerId}:{status:existing.status==='reserved'?'uncertain':existing.status};}
    const request=this.#tag(['publication-request',r.accountId,'surplus',r.idempotencyKey]);
    if(this.#db.prepare('SELECT id FROM inference_publications WHERE request_id=?').get(request))fail('PUBLICATION_REQUEST_CONFLICT');
    this.#db.prepare('INSERT INTO inference_publications(id,request_id,digest,status) VALUES(?,?,?,?)').run(id,request,r.digest,'reserved');
    return {status:'reserved'};
   }),
   published:r=>this.#transaction(()=>{
    const id=identity(r),row=this.#db.prepare('SELECT * FROM inference_publications WHERE id=?').get(id);
    if(!row||row.digest!==r.digest||row.status!=='reserved'||typeof r.offerId!=='string'||!/^[-a-zA-Z0-9_]{1,160}$/.test(r.offerId))fail('PUBLICATION_COMMIT_CONFLICT');
    this.#db.prepare("UPDATE inference_publications SET status='published',offer=? WHERE id=?").run(this.#encrypt(id,{offerId:r.offerId}),id);
   }),
   cancel:r=>{const id=identity(r);this.#db.prepare("UPDATE inference_publications SET status='cancelled' WHERE id=? AND digest=? AND status='reserved'").run(id,r.digest);},
   uncertain:r=>{const id=identity(r);this.#db.prepare("UPDATE inference_publications SET status='uncertain' WHERE id=? AND digest=? AND status='reserved'").run(id,r.digest);}
  });
 }
 close(){try{this.#db?.close();}finally{this.#db=undefined;this.#key?.fill(0);this.#identityKey?.fill(0);for(const lease of this.#leases.reverse())lease.close();this.#leases=[];}}
}
