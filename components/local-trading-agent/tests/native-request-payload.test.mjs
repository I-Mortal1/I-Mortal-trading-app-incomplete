import test from 'node:test';
import assert from 'node:assert/strict';
import {createWorkerDispatcher} from '../src/native-worker.mjs';
import {snapshotNativeEnvelope,snapshotAgentEnvelope} from '../src/native-request-snapshot.mjs';
const base=()=>({sourceOrigin:'https://wallet.example',message:{channel:'imortal.trading.v1',id:'11111111-1111-4111-8111-111111111111',method:'status'}});
for(const [name,payload] of Object.entries({array:[],null:null,text:'status',number:1,boolean:true}))
 test('reject '+name+' payload before current-release or session hooks',async()=>{
  const request=base();request.message.payload=payload;let current=0,sessions=0,reads=0;
  const dispatch=createWorkerDispatcher({allowedOrigin:request.sourceOrigin,service:{status:async()=>{reads++;return {};}},nativeHost:{requestTradingAuthorization:async()=>null},getSession:async()=>{sessions++;return 'native';},verifyReleaseCurrent:async()=>{current++;return true;}});
  assert.equal(await dispatch(request),null);
  assert.equal(current,0);assert.equal(sessions,0);assert.equal(reads,0);
  assert.throws(()=>snapshotAgentEnvelope({message:request.message}),/INVALID_NATIVE_REQUEST/);
 });
test('omitted and object payloads remain detached immutable wire data',()=>{
 assert.equal(Object.hasOwn(snapshotNativeEnvelope(base()).message,'payload'),false);
 const request=base();request.message.payload={page:1};const copy=snapshotNativeEnvelope(request);
 request.message.payload.page=2;assert.equal(copy.message.payload.page,1);assert(Object.isFrozen(copy.message.payload));
});
