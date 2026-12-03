// I_Mortal fixed trusted test worker. Never an app/model harness capability.
import {isAbsolute,basename,dirname} from 'node:path';
import {TradingStore} from '../../src/storage.mjs';
const [path,stage,...extra]=process.argv.slice(2);
if(extra.length||!isAbsolute(path??'')||basename(path)!=='journal.db'||!basename(dirname(path)).startsWith('imortal-cancel-crash-')||!['reserved','acknowledged','uncertain'].includes(stage))throw Error('I_Mortal_INVALID_TEST_SCOPE');
const store=new TradingStore(path);
await store.reserve({accountId:'public-account',grantId:'public-grant',intentId:'public-intent',notional:'1',maximum:'2'});
await store.record('public-grant','public-intent','submitted','public-order');
await store.reserveCancellation('public-account','public-grant','public-order');
if(stage!=='reserved')await store.recordCancellation('public-account','public-grant','public-order',stage);
process.stdout.write('I_Mortal_COMMITTED\n');
// Deliberately keep the database open. The parent terminates ONLY this worker.
setInterval(()=>{},60000);
