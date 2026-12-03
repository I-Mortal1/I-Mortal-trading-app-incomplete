// Explicit SOFTWARE test fixture. Does not prove an immutable installation,
// hardware root, source USB possession or a currently approved real release.
import {generateKeyPairSync,sign,createHash} from 'node:crypto';
import {readdir,readFile} from 'node:fs/promises';
import {join,relative,sep} from 'node:path';
import {canonical,digest} from '../src/storage.mjs';
import {SignedRuntimeReleaseVerifier} from '../src/signed-runtime-release.mjs';
export async function runtimeReleaseFixture(root,config){
 const key=generateKeyPairSync('ed25519'),files={};
 async function walk(path){for(const item of await readdir(path,{withFileTypes:true})){
  const next=join(path,item.name);if(item.isDirectory())await walk(next);
  else files[relative(root,next).split(sep).join('/')]=createHash('sha256').update(await readFile(next)).digest('hex');
 }}
 await walk(root);
 const payload={protocol:'imortal-release-v1',release:'a'.repeat(64),version:1,issued_at:1000,expires_at:1120,files};
 const signature=sign(null,Buffer.from(canonical(payload)),key.privateKey).toString('base64url');
 const runtimeReleaseVerifier=new SignedRuntimeReleaseVerifier({publicKey:key.publicKey,clock:()=>1001,
  immutableInstallation:async descriptor=>descriptor.root===root,
  currentRelease:async(release,version,hash)=>release===payload.release&&version===payload.version&&hash===digest(payload)});
 return {config:{...config,runtimeReleaseRoot:root,runtimeReleaseManifest:{payload,signature}},
  capabilities:{runtimeReleaseVerifier},key,payload};
}
