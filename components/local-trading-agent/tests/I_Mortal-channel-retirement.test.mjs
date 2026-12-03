// I_Mortal unsigned in-memory public fixtures. No files, credentials or signer.
import test from 'node:test';
import assert from 'node:assert/strict';
import {Readable,Writable} from 'node:stream';
import {createHash} from 'node:crypto';
import {serveModelReceiverChannel} from '../src/model-receiver-channel.mjs';
const denied=/^Error: PROTECTED_MODEL_CHANNEL_REQUIRED$/;
function fixture(release, {signal=null, receive=null}={}){
 const commands=[1,2].map(n=>({protocol:'imortal-model-completion-command-v1',requestId:`${n}`.repeat(8)+'-1111-1111-1111-111111111111',request:'public fixture',requestDigest:createHash('sha256').update('public fixture').digest('hex')}));
 let admissions=0,calls=0,releases=0,writes='';
 const input=Readable.from([Buffer.from(commands.map(c=>JSON.stringify(c)+'\n').join(''))]);
 const output=new Writable({write(chunk,_,done){writes+=chunk.toString();done();}});
 const peer=Object.freeze({publicFixture:true});
 const reply=wire=>{const command=JSON.parse(wire);return {protocol:'imortal-model-completion-result-v1',requestId:command.requestId,requestDigest:command.requestDigest,caller:{accountId:'fixture'},data:{publicResult:true}};};
 return {get admissions(){return admissions;},get calls(){return calls;},get releases(){return releases;},get writes(){return writes;},input,output,reply,
  run:()=>serveModelReceiverChannel({input,output,signal,admitMessage:async context=>{admissions++;return {peer,wireSha256:context.wireSha256,expiresAt:Date.now()+10000,release(){releases++;return release();}};},receive:async(actual,wire)=>{assert.equal(actual,peer);calls++;return receive?receive(wire,reply):reply(wire);}})};
}
test('synchronous void retirement preserves sequential permitted requests',async()=>{
 const f=fixture(()=>{});assert.equal((await f.run()).completed,2);
 assert.equal(f.admissions,2);assert.equal(f.releases,2);assert.equal(f.writes.trim().split('\n').length,2);
});
test('throwing retirement terminates before another admission and hides private errors',async()=>{
 const f=fixture(()=>{throw Error('SYNTHETIC_PRIVATE_RETIREMENT_DETAIL');});
 await assert.rejects(f.run(),denied);assert.equal(f.admissions,1);assert.equal(f.calls,1);assert.equal(f.releases,1);
 assert.ok(!f.writes.includes('SYNTHETIC_PRIVATE'));assert.ok(f.input.destroyed&&f.output.destroyed);
});
test('nonvoid retirement is uncertainty, not next-request authorization',async()=>{
 for(const value of [false,true,null,0,'public-fixture']){
  const f=fixture(()=>value);await assert.rejects(f.run(),denied);assert.equal(f.admissions,1);assert.equal(f.releases,1);
 }
});
test('pending asynchronous retirement cannot overlap another lease',async()=>{
 let settle;const pending=new Promise(resolve=>settle=resolve),f=fixture(()=>pending);
 await assert.rejects(f.run(),denied);assert.equal(f.admissions,1);settle();await new Promise(r=>setImmediate(r));assert.equal(f.admissions,1);
});
test('rejected retirement Promise is handled without raw output or unhandled rejection',async()=>{
 const f=fixture(()=>Promise.reject(Error('SYNTHETIC_PRIVATE_RETIREMENT_DETAIL')));
 await assert.rejects(f.run(),denied);await new Promise(r=>setImmediate(r));assert.equal(f.admissions,1);assert.ok(!f.writes.includes('SYNTHETIC_PRIVATE'));
});
test('arbitrary thenable is rejected without invoking its getter',async()=>{
 let reads=0;const f=fixture(()=>Object.defineProperty({},'then',{get(){reads++;throw Error('not called');}}));
 await assert.rejects(f.run(),denied);assert.equal(reads,0);assert.equal(f.admissions,1);
});
test('abort with failed retirement discards late response and does not retry',async()=>{
 let entered,finish;const ready=new Promise(r=>entered=r),pending=new Promise(r=>finish=r),controller=new AbortController();
 const f=fixture(()=>{throw Error('SYNTHETIC_PRIVATE');},{signal:controller.signal,receive:async(wire,reply)=>{entered();await pending;return reply(wire);}});
 const operation=f.run();await ready;controller.abort();await assert.rejects(operation,denied);
 finish();await new Promise(r=>setImmediate(r));assert.equal(f.releases,1);assert.equal(f.admissions,1);assert.equal(f.writes,'');
});
