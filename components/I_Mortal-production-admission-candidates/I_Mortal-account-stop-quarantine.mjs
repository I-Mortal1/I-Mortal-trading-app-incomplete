// I_Mortal UNSELECTED trusted storage candidate, never an agent/app capability.
// A local marker is not independent revocation, rollback or recovery authority.
import {types} from 'node:util';
const deny=()=>Error('TEE_PROTECTED_EXECUTION_UNCERTAIN');
function scope(value){
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))throw deny();
 const fields=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(fields);
 if(keys.length!==2||!['accountId','agentId'].every(k=>keys.includes(k)))throw deny();
 const result={};
 for(const key of keys){const field=fields[key];if(!field.enumerable||!Object.hasOwn(field,'value')||typeof field.value!=='string'||/^[A-Za-z0-9_.:-]{1,160}$/.exec(field.value)?.[0]!==field.value)throw deny();result[key]=field.value;}
 return Object.freeze(result);
}
function stopId(value){if(typeof value!=='string'||value.length!==36||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value))throw deny();return value;}
export class I_MortalAccountStopQuarantine {
 #db;
 constructor(database){if(!database||typeof database.prepare!=='function')throw deny();this.#db=database;}
 #read(who){
  const row=this.#db.prepare('SELECT account_id,agent_id,stop_id FROM I_Mortal_account_stop_quarantine WHERE account_id=? AND agent_id=?').get(who.accountId,who.agentId);
  if(row===undefined)return null;
  if(!row||typeof row!=='object'||types.isProxy(row))throw deny();
  const fields=Object.getOwnPropertyDescriptors(row);
  if(Reflect.ownKeys(fields).length!==3||!['account_id','agent_id','stop_id'].every(k=>fields[k]?.enumerable&&Object.hasOwn(fields[k],'value')))throw deny();
  if(fields.account_id.value!==who.accountId||fields.agent_id.value!==who.agentId)throw deny();
  return Object.freeze({accountId:who.accountId,agentId:who.agentId,stopId:stopId(fields.stop_id.value)});
 }
 read(value){const who=scope(value);try{return this.#read(who);}catch{throw deny();}}
 ensureBlocked(value,event){
  const who=scope(value),eventId=stopId(event);
  try{
   const existing=this.#read(who);if(existing)return existing;
   this.#db.prepare('INSERT OR IGNORE INTO I_Mortal_account_stop_quarantine(account_id,agent_id,stop_id) VALUES(?,?,?)').run(who.accountId,who.agentId,eventId);
   const record=this.#read(who);if(!record)throw deny();return record;
  }catch{throw deny();}
 }
}
