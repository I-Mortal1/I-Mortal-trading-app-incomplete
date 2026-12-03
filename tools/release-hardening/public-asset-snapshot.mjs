import {open,lstat,realpath} from 'node:fs/promises';
import {constants} from 'node:fs';
import {resolve} from 'node:path';

const maximum=256n*1024n*1024n;
const same=(a,b)=>['dev','ino','mode','nlink','size','mtimeNs','ctimeNs'].every(key=>a[key]===b[key]);
const regular=stat=>stat.isFile()&&stat.nlink===1n&&stat.size>=0n&&stat.size<=maximum;

// Build-time public-file snapshot only; not native workload/OS admission.
// expected is the builder's own bigint lstat result, never an authorization claim.
export async function readPublicAssetSnapshot(path,expected){
 let bytes;
 try{
  if(typeof path!=='string'||resolve(path)!==path||await realpath(path)!==path)throw Error();
  const linked=await lstat(path,{bigint:true});
  if(!regular(linked)||!same(expected,linked))throw Error();
  const flags=constants.O_RDONLY|(process.platform==='win32'?0:constants.O_NOFOLLOW|constants.O_NONBLOCK);
  const file=await open(path,flags);
  try{
   const before=await file.stat({bigint:true});
   if(!regular(before)||!same(expected,before))throw Error();
   bytes=Buffer.alloc(Number(before.size));
   let offset=0;
   while(offset<bytes.length){
    const {bytesRead}=await file.read(bytes,offset,Math.min(65536,bytes.length-offset),offset);
    if(bytesRead<1)throw Error();
    offset+=bytesRead;
   }
   const extra=Buffer.alloc(1);
   if((await file.read(extra,0,1,bytes.length)).bytesRead!==0)throw Error();
   const after=await file.stat({bigint:true}),current=await lstat(path,{bigint:true});
   if(!same(before,after)||!same(after,current)||!regular(current)||await realpath(path)!==path)throw Error();
   return bytes;
  }finally{await file.close();}
 }catch{
  bytes?.fill(0);
  throw Error('PUBLIC_ASSET_SNAPSHOT_REQUIRED');
 }
}
