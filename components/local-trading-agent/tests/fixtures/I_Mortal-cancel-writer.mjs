// I_Mortal fixed trusted test worker; never an app/model tool.
import {isAbsolute,basename,dirname} from 'node:path';
import {TradingStore} from '../../src/storage.mjs';
const [path,target,...extra]=process.argv.slice(2);
if(extra.length||!isAbsolute(path??'')||basename(path)!=='journal.db'||!basename(dirname(path)).startsWith('imortal-cancel-writers-')||!['first','second'].includes(target))throw Error('I_Mortal_INVALID_TEST_SCOPE');
const store=new TradingStore(path),account=target==='first'?'public-account':'other-account',grant=target==='first'?'public-grant':'other-grant';
process.stdout.write('I_Mortal_READY\n');
const timer=setTimeout(()=>process.stdin.destroy(),15000);
try{
 let input='';for await(const chunk of process.stdin){input+=chunk.toString('utf8');if(input.length>32)throw Error('I_Mortal_INVALID_TEST_SIGNAL');}
 if(input!=='I_Mortal_GO\n')throw Error('I_Mortal_INVALID_TEST_SIGNAL');
 try{await store.reserveCancellation(account,grant,'public-order');process.stdout.write('I_Mortal_WIN\n');}
 catch(error){if(error?.message!=='CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED')throw Error('I_Mortal_TEST_WRITE_FAILED');process.stdout.write('I_Mortal_LOSE\n');}
}finally{clearTimeout(timer);store.close();}
