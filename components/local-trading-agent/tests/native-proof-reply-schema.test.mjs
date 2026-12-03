import test from 'node:test';
import assert from 'node:assert/strict';
import {PassThrough,Writable} from 'node:stream';
import {parseStrictNativeJson} from '../src/strict-native-json.mjs';
import {serveNativeProofPipe} from '../src/native-proof-pipe.mjs';
import {publicTradingProofMessage} from './proof-challenge-fixture.mjs';

test('strict JSON detects escaped and nested duplicate names',()=>{
 for(const text of ['{"ok":false,"ok":true}','{"ok":false,"\\u006fk":true}','{"x":[{"id":1,"id":2}]}'])
  assert.throws(()=>parseStrictNativeJson(text));
 assert.deepEqual(parseStrictNativeJson('{"x":[{"id":1},{"id":2}],"text":"\\\"ok\\\":true"}'),{x:[{id:1},{id:2}],text:'"ok":true'});
});
test('strict JSON bounds nesting and preserves valid JSON values',()=>{
 assert.throws(()=>parseStrictNativeJson('['.repeat(66)+'0'+']'.repeat(66)));
 for(const value of [null,true,false,0,-1.5e23,'hello',[],{}, {a:[true,null,'\\']}])
  assert.deepEqual(parseStrictNativeJson(JSON.stringify(value)),value);
});
for(const [name,modify] of Object.entries({
 extra:r=>({...r,authority:true}),
 mixed:r=>({...r,error:'DEVICE_ENROLLMENT_REQUIRED'}),
 missingBoolean:r=>{delete r.ok;return r;},
 falseWithSignature:r=>({...r,ok:false,error:'DEVICE_ENROLLMENT_REQUIRED'}),
 untrustedError:r=>({channel:r.channel,id:r.id,parentRequestId:r.parentRequestId,ok:false,error:'UNTRUSTED_DIAGNOSTIC'}),
 duplicate:r=>JSON.stringify(r).replace('"ok":true','"ok":false,"ok":true'),
}))test('proof reply rejects '+name,async()=>{
 const input=new PassThrough();let resolved=false,denied=false;
 const output=new Writable({write(chunk,_,done){
  const request=JSON.parse(chunk.toString());
  if(request.channel==='imortal.trading-proof.v1'){
   const reply=modify({channel:request.channel,id:request.id,parentRequestId:request.parentRequestId,ok:true,signatureBase64:Buffer.alloc(64,7).toString('base64')});
   queueMicrotask(()=>input.write((typeof reply==='string'?reply:JSON.stringify(reply))+'\n'));
  }done();
 }});
 const running=serveNativeProofPipe({input,output,onReady:async api=>async()=>{
  try{await api.proveTradingDevicePossession('device',publicTradingProofMessage());resolved=true;}catch{denied=true;}
  return {ok:true};
 }});
 input.write('{"message":{"id":"parent"}}\n');
 await assert.rejects(running);await new Promise(resolve=>setImmediate(resolve));
 assert.equal(resolved,false);assert.equal(denied,true);
});
