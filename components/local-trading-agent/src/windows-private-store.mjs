import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
import {lstatSync,readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
let binding;
// Fixed package location only: no caller/env-selected library, command or path.
// Installation/measurement of this extra native artifact remains a release gate.
export function leaseWindowsPrivatePath(path,directory){
 if(process.platform!=='win32')throw Error('WINDOWS_STORE_POLICY_NOT_APPLICABLE');
 try{
  if(!binding){
   const file=fileURLToPath(new URL('../native/bin/windows-private-store.node',import.meta.url));
   const manifest=file+'.json',meta=lstatSync(file),pinMeta=lstatSync(manifest);
   if(meta.isSymbolicLink()||!meta.isFile()||meta.nlink!==1||meta.size>1024*1024||pinMeta.isSymbolicLink()||!pinMeta.isFile()||pinMeta.nlink!==1||pinMeta.size>4096)throw Error();
   const pin=JSON.parse(readFileSync(manifest,'utf8'));
   if(pin.protocol!=='imortal-windows-private-store-v1'||pin.arch!==process.arch||! /^[a-f0-9]{64}$/.test(pin.sha256??'')||createHash('sha256').update(readFileSync(file)).digest('hex')!==pin.sha256)throw Error();
   binding=createRequire(import.meta.url)(file);
   if(typeof binding.lease!=='function')throw Error();
  }
  return binding.lease(path,directory);
 }catch{throw Error(directory?'PRIVATE_STORE_DIRECTORY_WINDOWS_ACL_REQUIRED':'PRIVATE_STORE_FILE_WINDOWS_ACL_REQUIRED');}
}
