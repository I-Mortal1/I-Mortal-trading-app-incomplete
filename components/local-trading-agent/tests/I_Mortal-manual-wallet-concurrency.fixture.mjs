// Public fixture only. The supervisor owns the database directory and pipes.
import assert from 'node:assert/strict';
import {createInterface} from 'node:readline';
import {WalletExecutionJournal} from '../src/wallet-execution-journal.mjs';

const [path,role,scenario]=process.argv.slice(2);
assert.ok(['a','b'].includes(role)&&['separate','shared'].includes(scenario));
const caller=id=>({accountId:'account-'+id,ownerDeviceId:'device-'+id,sessionId:'session-'+id});
const other=role==='a'?'b':'a';
const ownCaller=caller(role);
const journal=new WalletExecutionJournal(path);
const reader=createInterface({input:process.stdin,crlfDelay:Infinity});
const commands=reader[Symbol.asyncIterator]();
const waitFor=async expected=>assert.equal((await commands.next()).value,expected);
try{
 console.log('ready');
 await waitFor('reserve');
 let reserved=false;
 try{
  journal.reserve({requestId:role,caller:ownCaller,planDigest:role.repeat(64),chainId:8453,
   signerAddress:'0x'+(scenario==='shared'?'a':role).repeat(40),nonce:7});
  reserved=true;
 }catch(error){assert.equal(error.message,'EXECUTION_ALREADY_RESERVED');}
 console.log(reserved?'reserved':'denied');
 await waitFor('verify');
 assert.equal(journal.read(ownCaller,other),null);
 assert.throws(()=>journal.transition(ownCaller,other,'reserved','signing'),/EXECUTION_RESERVATION_REQUIRED/);
 assert.throws(()=>journal.transition({...ownCaller,sessionId:'different-session'},role,'reserved','signing'),
  /EXECUTION_RESERVATION_REQUIRED/);
 if(reserved){
  assert.equal(journal.read(ownCaller,role).state,'reserved');
  // This changes only the local fixture state. No signing method is called.
  journal.transition(ownCaller,role,'reserved','signing');
  assert.equal(journal.read(ownCaller,role).state,'signing');
 }
 console.log('verified');
}finally{
 reader.close();
 journal.close();
}
