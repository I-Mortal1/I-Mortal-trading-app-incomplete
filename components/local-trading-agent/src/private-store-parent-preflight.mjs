// I_Mortal POSIX preflight before directory creation; not race-safe admission.
import {lstatSync} from 'node:fs';
import {dirname} from 'node:path';
import {requirePrivatePosixAncestor} from './private-store-ancestor-policy.mjs';
export function requireSafeExistingStoreParents(parent){
 if(process.platform==='win32')return; // Windows retains its native ACL checks.
 const uid=process.getuid();let current=parent;
 for(;;){
  let metadata;
  try{metadata=lstatSync(current);}catch(error){if(error.code!=='ENOENT')throw error;}
  if(metadata){
   if(current===parent&&(!metadata.isDirectory()||metadata.isSymbolicLink()))throw Error('PRIVATE_STORE_DIRECTORY_REQUIRED');
   requirePrivatePosixAncestor(metadata.mode,metadata.uid,uid);
  }
  const next=dirname(current);if(next===current)break;current=next;
 }
}
