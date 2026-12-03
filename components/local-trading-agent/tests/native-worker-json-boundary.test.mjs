import test from 'node:test';
import assert from 'node:assert/strict';
import {serveNativeWorker} from '../src/native-worker.mjs';

for(const [name,wire] of Object.entries({
 duplicate:'{"account":"first","account":"second"}',
 escapedAlias:'{"account":"first","\\u0061ccount":"second"}',
 nested:'{"transaction":{"network":"first","network":"second"}}',
 excessiveNesting:'['.repeat(66)+'0'+']'.repeat(66),
}))test('ordinary worker rejects '+name+' before dispatch',async()=>{
 let calls=0,writes=0;
 await assert.rejects(serveNativeWorker({input:[Buffer.from(wire+'\n')],
  output:{write(){writes++;return true;}},dispatch:async()=>{calls++;return {ok:true};}}),/INVALID_NATIVE_REQUEST/);
 assert.equal(calls,0);assert.equal(writes,0);
});
test('ordinary worker preserves legitimate repeated names in separate objects and quoted text',async()=>{
 const value={transactions:[{network:'one'},{network:'two'}],text:'"account":"first","account":"second"'};
 const bytes=Buffer.from(JSON.stringify(value)+'\n');let calls=0;
 await serveNativeWorker({input:[bytes.subarray(0,20),bytes.subarray(20)],
  output:{write(){return true;}},dispatch:async received=>{calls++;assert.deepEqual(received,value);return {ok:true};}});
 assert.equal(calls,1);
});
