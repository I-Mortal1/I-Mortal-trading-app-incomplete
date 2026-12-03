import test from 'node:test';
import assert from 'node:assert/strict';
import {parseStrictNativeJson} from '../src/strict-native-json.mjs';
import {serveNativeWorker} from '../src/native-worker.mjs';
for(const number of ['1e400','-1e400','9e9999'])test('native JSON rejects overflow '+number+' before dispatch',async()=>{
 const wire='{"payload":{"value":'+number+'}}';let calls=0,writes=0;
 assert.throws(()=>parseStrictNativeJson(wire));
 await assert.rejects(serveNativeWorker({input:[wire+'\n'],output:{write(){writes++;return true;}},dispatch:async()=>{calls++;return {ok:true};}}),/INVALID_NATIVE_REQUEST/);
 assert.equal(calls,0);assert.equal(writes,0);
});
test('native JSON preserves finite numbers and numeric-looking strings',()=>{
 const value={numbers:[0,-1,1e200,0.25],text:'1e400'};
 assert.deepEqual(parseStrictNativeJson(JSON.stringify(value)),value);
});
