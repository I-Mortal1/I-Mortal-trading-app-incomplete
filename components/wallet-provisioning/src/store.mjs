import {DatabaseSync} from 'node:sqlite';
import {mkdirSync,lstatSync,realpathSync,chmodSync} from 'node:fs';
import {isAbsolute,dirname,resolve} from 'node:path';
import {digest} from './contract.mjs';
const slot=value=>{if(typeof value!=='string'||!/^[a-f0-9]{64}$/.test(value))throw Error('INVALID_PROVISIONING_SLOT');return value;};
// Ciphertext-only local journal. Slots are opaque broker-issued keyed locators;
// there is no account ID, device ID, private key, public key or address in SQLite.
// Rollback protection comes from the root's durable lifecycle, not this database.
export class SealedWalletStore{
 #db;
 constructor(path,{verifyWindowsPrivateDirectory}={}){
  if(!isAbsolute(path))throw Error('PRIVATE_WALLET_STORE_REQUIRED');
  const parent=dirname(path);mkdirSync(parent,{recursive:true,mode:0o700});const directory=lstatSync(parent);
  if(directory.isSymbolicLink()||realpathSync(parent)!==resolve(parent)||process.platform!=='win32'&&(directory.uid!==process.getuid()||(directory.mode&0o077)))throw Error('PRIVATE_WALLET_STORE_REQUIRED');
  if(process.platform==='win32'&&(typeof verifyWindowsPrivateDirectory!=='function'||verifyWindowsPrivateDirectory(parent)!==true))throw Error('PRIVATE_WALLET_STORE_REQUIRED');
  try{const file=lstatSync(path);if(!file.isFile()||file.isSymbolicLink()||file.nlink!==1||process.platform!=='win32'&&(file.uid!==process.getuid()||(file.mode&0o077)))throw Error('PRIVATE_WALLET_STORE_REQUIRED');}catch(error){if(error.code!=='ENOENT')throw error;}
  this.#db=new DatabaseSync(path);if(process.platform!=='win32')chmodSync(path,0o600);
  this.#db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;
   CREATE TABLE IF NOT EXISTS sealed_wallets(slot TEXT PRIMARY KEY,binding_digest TEXT NOT NULL,state TEXT NOT NULL,sealed TEXT);
  `);
 }
 async read(key){return this.#db.prepare('SELECT state,binding_digest AS bindingDigest,sealed FROM sealed_wallets WHERE slot=?').get(slot(key))??null;}
 async reserve(key,binding){if(slot(key)!==binding.storageSlot)throw Error('INVALID_PROVISIONING_SLOT');try{this.#db.prepare("INSERT INTO sealed_wallets VALUES(?,?,'reserved',NULL)").run(slot(key),digest(binding));}catch{throw Error('WALLET_ALREADY_PROVISIONED_OR_REQUIRES_RECOVERY');}}
 async commit(key,binding,result){
  if(slot(key)!==binding.storageSlot)throw Error('INVALID_PROVISIONING_SLOT');
  const sealed=JSON.stringify({version:result.version,bindingDigest:result.bindingDigest,sealed:result.sealed,receipt:result.receipt});
  if(sealed.length>180000||result.bindingDigest!==digest(binding))throw Error('INVALID_SEALED_WALLET_RESULT');
  const changed=this.#db.prepare("UPDATE sealed_wallets SET state='committed',sealed=? WHERE slot=? AND binding_digest=? AND state='reserved'").run(sealed,slot(key),digest(binding));if(changed.changes!==1)throw Error('WALLET_PROVISIONING_REQUIRES_RECOVERY');
 }
 async markUncertain(key,binding){this.#db.prepare("UPDATE sealed_wallets SET state='uncertain' WHERE slot=? AND binding_digest=? AND state='reserved'").run(slot(key),digest(binding));}
 close(){this.#db.close();}
}
