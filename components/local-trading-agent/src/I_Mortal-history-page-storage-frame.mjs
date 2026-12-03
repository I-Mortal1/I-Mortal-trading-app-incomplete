// Unselected wire format for protected history storage. An admitted writer
// must make the manifest current only after every chunk is durable.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {canonical,digest} from './I_Mortal-public-canonical.mjs';
import {publicReply} from './public-native-reply.mjs';

const protocol='imortal-protected-history-storage-v1';
const chunkBytes=32768, maxChunks=8;
const framedChunks=new WeakSet();
const ref=/^[a-f0-9]{64}$/;
const sha=data=>createHash('sha256').update(data).digest('hex');
const deny=()=>{throw Error('PROTECTED_HISTORY_STORAGE_FRAME_INVALID');};
const hasFields=(value,fields)=>value!==null&&typeof value==='object'&&Object.keys(value).sort().join(',')===fields;
const isRevision=value=>Number.isSafeInteger(value)&&value>=1;
const pagePin=(page,revision)=>digest({protocol:'imortal-protected-history-page-v1',revision,page});

export function isFramedHistoryChunk(chunk){return framedChunks.has(chunk);}

export function frameHistoryPage(page,revision){
 if(!isRevision(revision))deny();
 const snapshot=publicReply(page);
 const bytes=Buffer.from(canonical(snapshot));
 if(!bytes.length||bytes.length>chunkBytes*maxChunks)deny();
 const chunks=[],chunkDigests=[];
 for(let offset=0;offset<bytes.length;offset+=chunkBytes){
  const block=bytes.subarray(offset,offset+chunkBytes);
  chunkDigests.push(sha(block));
  const chunk=Object.freeze({index:chunks.length,data:block.toString('base64')});
  framedChunks.add(chunk);
  chunks.push(chunk);
 }
 const manifest=Object.freeze({protocol,revision,byteLength:bytes.length,payloadDigest:sha(bytes),
  pageDigest:pagePin(snapshot,revision),chunkDigests:Object.freeze(chunkDigests)});
 return Object.freeze({manifest,chunks:Object.freeze(chunks)});
}

export function restoreHistoryPage(frame,expectedRevision,expectedDigest){
 try{
  // Reject active data and bound the manifest before decoding base64. The
  // general public-wire cap is per record, so snapshot each chunk separately.
  if(!isRevision(expectedRevision)||typeof expectedDigest!=='string'||!ref.test(expectedDigest)||
     typeof frame!=='object'||frame===null||types.isProxy(frame)||
     Reflect.ownKeys(frame).length!==2)deny();
  const head=Object.getOwnPropertyDescriptor(frame,'manifest'),body=Object.getOwnPropertyDescriptor(frame,'chunks');
  if(!head||!body||!Object.hasOwn(head,'value')||!Object.hasOwn(body,'value'))deny();
  const manifest=publicReply(head.value),chunks=body.value;
  if(!hasFields(manifest,'byteLength,chunkDigests,pageDigest,payloadDigest,protocol,revision')||
     manifest.protocol!==protocol||manifest.revision!==expectedRevision||manifest.pageDigest!==expectedDigest||
     typeof manifest.payloadDigest!=='string'||!ref.test(manifest.payloadDigest)||
     !Number.isSafeInteger(manifest.byteLength)||manifest.byteLength<1||manifest.byteLength>chunkBytes*maxChunks||
     !Array.isArray(manifest.chunkDigests))deny();
  const count=Math.ceil(manifest.byteLength/chunkBytes);
  if(manifest.chunkDigests.length!==count||manifest.chunkDigests.some(value=>typeof value!=='string'||!ref.test(value))||
     !Array.isArray(chunks)||types.isProxy(chunks)||Reflect.ownKeys(chunks).length!==count+1||
     Object.getOwnPropertyDescriptor(chunks,'length')?.value!==count)deny();
  const parts=[];
  for(let index=0;index<count;index++){
   const entry=Object.getOwnPropertyDescriptor(chunks,String(index));
   if(!entry||!Object.hasOwn(entry,'value'))deny();
   const chunk=entry.value,size=Math.min(chunkBytes,manifest.byteLength-index*chunkBytes);
   if(chunk===null||typeof chunk!=='object'||types.isProxy(chunk)||
      ![null,Object.prototype].includes(Object.getPrototypeOf(chunk))||Reflect.ownKeys(chunk).length!==2)deny();
   const data=Object.getOwnPropertyDescriptor(chunk,'data')?.value;
   if(Object.getOwnPropertyDescriptor(chunk,'index')?.value!==index||
      typeof data!=='string'||data.length!==4*Math.ceil(size/3))deny();
   const bytes=Buffer.from(data,'base64');
   if(bytes.length!==size||bytes.toString('base64')!==data||sha(bytes)!==manifest.chunkDigests[index])deny();
   parts.push(bytes);
  }
  const bytes=Buffer.concat(parts,manifest.byteLength);
  if(sha(bytes)!==manifest.payloadDigest)deny();
  const page=publicReply(JSON.parse(bytes.toString('utf8')));
  if(!bytes.equals(Buffer.from(canonical(page)))||pagePin(page,expectedRevision)!==expectedDigest)deny();
  return page;
 }catch{deny();}
}
