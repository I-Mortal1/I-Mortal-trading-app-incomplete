// Offline byte exchange fixture. The parent owns both pipes and the test store.
import assert from 'node:assert/strict';
import {ZksyncV3ReviewAuthorityClient,ZksyncV3ReviewAuthorityWireTransport}
 from '../src/I_Mortal-zksync-v3-review-authority-client.mjs';

const input=process.stdin[Symbol.asyncIterator]();

async function readFrame(){
 let received=Buffer.alloc(0),size;
 while(size===undefined||received.length<size+4){
  const {done,value}=await input.next();
  if(done||value.length>1028-received.length)throw Error('FIXTURE_FRAME_INVALID');
  received=Buffer.concat([received,value]);
  if(received.length>=4){
   size=received.readUInt32BE();
   if(size===0||size>1024||received.length>size+4)throw Error('FIXTURE_FRAME_INVALID');
  }
 }
 return received.subarray(4);
}
try{
 const authority=new ZksyncV3ReviewAuthorityClient(new ZksyncV3ReviewAuthorityWireTransport({
  async exchangeFrame(frame){
   const header=Buffer.alloc(4);
   header.writeUInt32BE(frame.length);
   process.stdout.write(Buffer.concat([header,frame]));
   const reply=await readFrame();
   if(reply.equals(Buffer.from('-')))throw Error('FIXTURE_AUTHORITY_DENIED');
   return reply;
  },
 }));
 const scope={operationId:'1'.repeat(64),peerIds:['2'.repeat(64),'3'.repeat(64)],
  planSha256:'1e781b2872957ba62263a490b0cd8525a90520cf39560bc69e6ae4632f591f2d'};
 const claim=await authority.consumeReview(scope);
 assert.equal(await authority.isReviewCurrent(claim),true);
 assert.equal(await authority.completeReview({...claim,resultDigest:'9'.repeat(64)}),true);
 await assert.rejects(authority.isReviewCurrent(claim),{message:'ZKSYNC_V3_REVIEW_AUTHORITY_CHANNEL_REQUIRED'});
}finally{
 await input.return();
}
