import test from 'node:test';
import assert from 'node:assert/strict';
import {PassThrough,Writable} from 'node:stream';
import {serveNativeProofPipe} from '../src/native-proof-pipe.mjs';
import {publicTradingProofMessage} from './proof-challenge-fixture.mjs';
const id='11111111-1111-4111-8111-111111111111';
for(const [name,device,message] of [['arbitrary signing bytes','device',Buffer.from('unscoped bytes')],['mismatched device','other-device',publicTradingProofMessage()]]){
 test('proof pipe rejects '+name+' before writing a proof request',async()=>{
  const input=new PassThrough();let denied=false,proofs=0;
  const output=new Writable({write(chunk,_,done){const frame=JSON.parse(chunk.toString());if(frame.channel==='imortal.trading-proof.v1'){
   proofs++;queueMicrotask(()=>input.write(JSON.stringify({channel:frame.channel,id:frame.id,parentRequestId:id,ok:true,signatureBase64:Buffer.alloc(64,7).toString('base64')})+'\n'));
  }else input.end();done();}});
  const result=serveNativeProofPipe({input,output,onReady:async api=>async()=>{try{await api.proveTradingDevicePossession(device,message);}catch{denied=true;}return {ok:true};}});
  input.write(JSON.stringify({message:{id}})+'\n');await result;assert.equal(denied,true);assert.equal(proofs,0);
 });
}
