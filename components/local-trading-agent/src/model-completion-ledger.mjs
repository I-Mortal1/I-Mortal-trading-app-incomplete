import {DatabaseSync} from 'node:sqlite';
import {createHmac} from 'node:crypto';
import {mkdirSync,lstatSync,realpathSync,openSync,closeSync} from 'node:fs';
import {dirname,isAbsolute,resolve} from 'node:path';
import {leaseWindowsPrivatePath} from './windows-private-store.mjs';
import {requireSafeExistingStoreParents} from './private-store-parent-preflight.mjs';
const deny=()=>{throw Error('MODEL_COMPLETION_RESERVATION_REQUIRED');};
const integer=(n,max)=>Number.isSafeInteger(n)&&n>=0&&n<=max;
// Trusted server ledger only. Never give this object/path/storage key to a model.
// Independent protected index key only, never a wallet/device signing key.
// Stores keyed identity tags/counters; no prompts, responses or provider secrets.
// Single-host durable software adapter, NOT production multi-region acceptance.
export class ModelCompletionLedger {
 #db;#key;#leases=[];
 constructor({path,storageKey}){
  try{
   if(!['win32','linux'].includes(process.platform)||!isAbsolute(path)||resolve(path)!==path||!Buffer.isBuffer(storageKey)||storageKey.length!==32)deny();
   const parent=dirname(path);requireSafeExistingStoreParents(parent);mkdirSync(parent,{recursive:true,mode:0o700});
   const check=(name,directory)=>{const stat=lstatSync(name);if(stat.isSymbolicLink()||(directory?!stat.isDirectory():!stat.isFile()||stat.nlink!==1))deny();if(process.platform==='win32')this.#leases.push(leaseWindowsPrivatePath(name,directory));else if(stat.uid!==process.getuid()||(stat.mode&0o077)||realpathSync(name)!==name)deny();};
   check(parent,true);requireSafeExistingStoreParents(parent);
   // Reject orphan sidecars before creation or copying the protected index key.
   for(const suffix of ['-wal','-shm','-journal']){try{lstatSync(path+suffix);}catch(e){if(e.code==='ENOENT')continue;throw e;}check(path+suffix,false);}
   let fd;try{fd=openSync(path,'wx',0o600);}catch(e){if(e.code!=='EEXIST')throw e;}finally{if(fd!==undefined)closeSync(fd);}
   check(path,false);
   this.#key=Buffer.from(storageKey);this.#db=new DatabaseSync(path);
   this.#db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;
    CREATE TABLE IF NOT EXISTS model_meta(name TEXT PRIMARY KEY,value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS model_days(account TEXT NOT NULL,day INTEGER NOT NULL,requests INTEGER NOT NULL,maximum_cost INTEGER NOT NULL,PRIMARY KEY(account,day));
    CREATE TABLE IF NOT EXISTS model_requests(id TEXT PRIMARY KEY,account TEXT NOT NULL,digest TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('reserved','completed','denied','uncertain')));
    CREATE INDEX IF NOT EXISTS model_active ON model_requests(account,state);`);
   this.#transaction(()=>{const pin=this.#tag(['key-check-v1']),row=this.#db.prepare("SELECT value FROM model_meta WHERE name='key-check'").get();if(row?row.value!==pin:this.#db.prepare('SELECT count(*) AS n FROM model_requests').get().n!==0)deny();if(!row)this.#db.prepare("INSERT INTO model_meta VALUES('key-check',?)").run(pin);});
  }catch{try{this.close();}catch{}deny();}
 }
 #tag(value){return createHmac('sha256',this.#key).update(JSON.stringify(value)).digest('hex');}
 #transaction(fn){let began=false;try{this.#db.exec('BEGIN IMMEDIATE');began=true;const r=fn();this.#db.exec('COMMIT');return r;}catch{if(began){try{this.#db.exec('ROLLBACK');}catch{}}deny();}}
 reserve({accountId,requestId,requestDigest,now,maxRequestsPerDay,maxCostMicrousd,dailyCostLimitMicrousd,maxConcurrentRequests}){
  if(typeof accountId!=='string'||!accountId||accountId.length>256||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(requestId??'')||!/^[a-f0-9]{64}$/.test(requestDigest??'')||!integer(now,8640000000000000)||!integer(maxRequestsPerDay,1000000)||maxRequestsPerDay<1||!integer(maxCostMicrousd,10000000000)||maxCostMicrousd<1||!integer(dailyCostLimitMicrousd,10000000000)||!integer(maxConcurrentRequests,32)||maxConcurrentRequests<1)deny();
  const account=this.#tag(['account',accountId]),id=this.#tag(['request',accountId,requestId]),digest=this.#tag(['digest',requestDigest]),day=Math.floor(now/86400000);
  return this.#transaction(()=>{
   const latest=this.#db.prepare("SELECT value FROM model_meta WHERE name='latest-day'").get();if(latest&&(!/^(?:0|[1-9][0-9]{0,8})$/.test(latest.value)||day<Number(latest.value)))deny();
   if(this.#db.prepare('SELECT id FROM model_requests WHERE id=?').get(id))deny();
   const bucket=this.#db.prepare('SELECT * FROM model_days WHERE account=? AND day=?').get(account,day);
   if(bucket&&(!integer(bucket.requests,1000000)||!integer(bucket.maximum_cost,10000000000)))deny();
   const active=this.#db.prepare("SELECT count(*) AS n FROM model_requests WHERE account=? AND state IN ('reserved','uncertain')").get(account).n;
   if(active>=maxConcurrentRequests||(bucket?.requests??0)>=maxRequestsPerDay||(bucket?.maximum_cost??0)+maxCostMicrousd>dailyCostLimitMicrousd)deny();
   this.#db.prepare('INSERT INTO model_requests VALUES(?,?,?,?)').run(id,account,digest,'reserved');
   this.#db.prepare('INSERT INTO model_days VALUES(?,?,1,?) ON CONFLICT(account,day) DO UPDATE SET requests=requests+1,maximum_cost=maximum_cost+excluded.maximum_cost').run(account,day,maxCostMicrousd);
   this.#db.prepare("INSERT INTO model_meta VALUES('latest-day',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value").run(String(day));
   return Object.freeze({id,digest});
  });
 }
 finish(reservation,state){
  if(!reservation||!/^[a-f0-9]{64}$/.test(reservation.id??'')||!/^[a-f0-9]{64}$/.test(reservation.digest??'')||!['completed','denied','uncertain'].includes(state))deny();
  return this.#transaction(()=>{const row=this.#db.prepare('SELECT * FROM model_requests WHERE id=?').get(reservation.id);if(!row||row.digest!==reservation.digest||row.state!=='reserved')deny();this.#db.prepare('UPDATE model_requests SET state=? WHERE id=?').run(state,reservation.id);});
 }
 close(){try{this.#db?.close();}finally{this.#db=undefined;this.#key?.fill(0);for(const lease of this.#leases.reverse())lease.close();this.#leases=[];}}
}
