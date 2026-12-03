// Unselected client for an independently admitted native history channel.
import {randomUUID} from 'node:crypto';
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {canonical,digest} from './I_Mortal-public-canonical.mjs';
import {isFramedHistoryChunk} from './I_Mortal-history-page-storage-frame.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {publicReply} from './public-native-reply.mjs';

const requestProtocol='imortal-history-native-request-v1';
const replyProtocol='imortal-history-native-reply-v1';
const code='PROTECTED_HISTORY_NATIVE_DENIED_OR_UNCERTAIN';
const maxBytes=49152;
const deny=()=>{throw Error(code);};

function wireChunk(value){
 if(!value||Object.keys(value).sort().join(',')!=='data,index'||
    !Number.isInteger(value.index)||value.index<0||value.index>=8||
    typeof value.data!=='string'||value.data.length<4||value.data.length>43692)deny();
 const bytes=Buffer.from(value.data,'base64');
 if(bytes.length<1||bytes.length>32768||bytes.toString('base64')!==value.data)deny();
 return Object.freeze({index:value.index,data:value.data});
}

export function historyStorageNativePorts(transport){
 const gateway=pinGateway(transport,['exchange'],code);
 const exchange=async(operation,caller,scope,payload)=>{
  const deadline=new I_MortalBoundedOperation();
  try{
   const request=publicReply({protocol:requestProtocol,operation,nonce:randomUUID(),
    owner:I_MortalCallerIdentity(caller),scope,
    payload:operation==='put-chunk'?{reference:payload.reference}:payload});
   // This opaque field travels only on the admitted storage channel. The
   // framer already inspected the source page before producing the chunk.
   if(operation==='put-chunk'){
    if(!isFramedHistoryChunk(payload.chunk))deny();
    request.payload.chunk=wireChunk(payload.chunk);
   }
   const bytes=canonical(request);
   if(Buffer.byteLength(bytes)>maxBytes)deny();
   const {value}=await deadline.wait(()=>gateway.invoke('exchange',bytes));
   if(typeof value!=='string'||value.length>maxBytes||Buffer.byteLength(value)>maxBytes)deny();
   const decoded=JSON.parse(value);
   if(!decoded||Object.keys(decoded).sort().join(',')!=='nonce,operation,protocol,requestDigest,result')deny();
   let reply;
   if(operation==='read-chunk'){
    const {result,...envelope}=decoded;
    reply={...publicReply(envelope),result:wireChunk(result)};
   }else reply=publicReply(decoded);
   if(!reply||Object.keys(reply).sort().join(',')!=='nonce,operation,protocol,requestDigest,result'||
      canonical(reply)!==value||reply.protocol!==replyProtocol||reply.operation!==operation||
      reply.nonce!==request.nonce||reply.requestDigest!==digest(request))deny();
   gateway.current();
   deadline.assertCurrent();
   return reply.result;
  }catch{deny();}
  finally{deadline.retire();}
 };
 return Object.freeze({
  chunks:Object.freeze({
   putImmutable:(owner,scope,reference,chunk)=>exchange('put-chunk',owner,scope,{reference,chunk}),
   read:(owner,scope,reference)=>exchange('read-chunk',owner,scope,{reference}),
  }),
  manifests:Object.freeze({
   readCurrent:(owner,scope)=>exchange('read-manifest',owner,scope,null),
   compareAndPublish:(owner,scope,expected,manifest)=>exchange('publish-manifest',owner,scope,{expected,manifest}),
  }),
 });
}
