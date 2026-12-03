// Public release verification only. Signing keys never enter this process.
// Native current-release and immutable-installation authorities are mandatory;
// JSON configuration, caller flags and the manifest's own keys are not authority.
import {createHash,KeyObject,verify} from 'node:crypto';
import {types as utilTypes} from 'node:util';
import {lstat,realpath,opendir,open} from 'node:fs/promises';
import {isAbsolute,resolve,relative,join,sep} from 'node:path';
import {canonical,digest} from './storage.mjs';
const hex=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&Object.keys(value).length===keys.length&&keys.every(k=>Object.hasOwn(value,k));
const denies=()=>Error('SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED');
const identity=stat=>[stat.dev,stat.ino,stat.mode,stat.nlink,stat.size,stat.mtimeNs,stat.ctimeNs].map(String).join(':');

function publicSnapshot(input){
 let nodes=0,bytes=0;const active=new Set();
 function copy(value,depth){
  if(++nodes>30000||depth>32)throw denies();
  if(value===null||typeof value==='boolean')return value;
  if(typeof value==='number'){if(!Number.isSafeInteger(value))throw denies();return value;}
  if(typeof value==='string'){bytes+=Buffer.byteLength(value);if(bytes>2_100_000)throw denies();return value;}
  if(!value||typeof value!=='object'||utilTypes.isProxy(value)||active.has(value)||Object.getPrototypeOf(value)!==Object.prototype)throw denies();
  const descriptors=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(descriptors);
  if(keys.length>10000)throw denies();
  active.add(value);const out={};
  for(const key of keys){
   const entry=descriptors[key];
   if(typeof key!=='string'||!entry.enumerable||!Object.hasOwn(entry,'value')||['__proto__','constructor','prototype'].includes(key))throw denies();
   bytes+=Buffer.byteLength(key);if(bytes>2_100_000)throw denies();
   Object.defineProperty(out,key,{value:copy(entry.value,depth+1),enumerable:true});
  }
  active.delete(value);return Object.freeze(out);
 }
 return copy(input,0);
}

function publicInventory(input){
 const files=publicSnapshot(input),entries=Object.entries(files);
 if(entries.length<1||entries.length>10000)throw denies();
 for(const [name,hash] of entries){
  if(!/^[A-Za-z0-9_@.+/-]+$/.test(name)||name.startsWith('/')||name.length>1024||!hex(hash))throw denies();
  const parts=name.split('/');if(parts.length>32)throw denies();
  for(const part of parts){
   const lower=part.toLowerCase();
   if(!part||part==='.'||part==='..'||lower.startsWith('.env')||
      ['.git','.ssh','.aws','.npmrc','.netrc','credentials','secrets','private-review','protected security','id_rsa','id_dsa','id_ecdsa','id_ed25519'].includes(lower)||
      /^(?:credentials?|secrets?)\.(?:json|yaml|yml|toml|ini|conf)$/.test(lower)||
      /\.(?:key|pem|p12|pfx|jks|keystore|kdbx|dmp|core|map)$/.test(lower)||lower.endsWith('.dsym'))throw denies();
  }
 }
 return files;
}

export class SignedRuntimeReleaseVerifier {
 #key;#current;#immutable;#clock;#last=-1;#receipts=new WeakMap();
 // Private-field presence cannot be forged by copying this class's prototype.
 // This recognizes a constructed verifier, not an approved signing authority.
 static isVerifier(value){return value!==null&&typeof value==='object'&&#receipts in value;}
 // Pure denial policy only; true is not a signature, content audit or admission.
 static isPublicInventory(value){try{publicInventory(value);return true;}catch{return false;}}
 constructor({publicKey,currentRelease,immutableInstallation,clock}){
  if(!(publicKey instanceof KeyObject)||publicKey.type!=='public'||publicKey.asymmetricKeyType!=='ed25519'||
     typeof currentRelease!=='function'||typeof immutableInstallation!=='function'||typeof clock!=='function')throw denies();
  this.#key=publicKey;this.#current=currentRelease;this.#immutable=immutableInstallation;this.#clock=clock;
 }
 #now(){const value=this.#clock();if(!Number.isSafeInteger(value)||value<0||value<this.#last)throw denies();this.#last=value;return value;}
 async verify(options){
  try{
   const snapshot=publicSnapshot(options);
   if(!exact(snapshot,['root','manifest','entry']))throw denies();
   const {root,manifest:wire,entry}=snapshot;
   // Manifest is an already parsed PUBLIC object from the trusted launcher.
   // Canonical ASCII matches imortal-release-v1 in the Python verifier.
   if(!exact(wire,['payload','signature'])||typeof wire.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(wire.signature))throw denies();
   const p=wire.payload;
   if(!exact(p,['protocol','release','version','issued_at','expires_at','files'])||p.protocol!=='imortal-release-v1'||
      !hex(p.release)||!Number.isSafeInteger(p.version)||p.version<1||
      !Number.isSafeInteger(p.issued_at)||p.issued_at<0||!Number.isSafeInteger(p.expires_at)||
      !exact(p.files,Object.keys(p.files??{}))||Object.keys(p.files).length<1||Object.keys(p.files).length>10000)throw denies();
   publicInventory(p.files);
   const encoded=Buffer.from(canonical(p));
   if(encoded.length>2_000_000||encoded.some(v=>v>127))throw denies();
   const signature=Buffer.from(wire.signature,'base64url');
   if(signature.length!==64||signature.toString('base64url')!==wire.signature||!verify(null,encoded,this.#key,signature))throw denies();
   const manifestDigest=digest(p),initial=this.#now();
   function fresh(now){if(!(p.issued_at<=now&&now<p.expires_at))throw denies();}
   fresh(initial);
   if(typeof root!=='string'||typeof entry!=='string'||!isAbsolute(root)||!isAbsolute(entry)||
      resolve(root)!==root||resolve(entry)!==entry||await realpath(root)!==root||await realpath(entry)!==entry||
      !(await lstat(root)).isDirectory())throw denies();
   const entryName=relative(root,entry).split(sep).join('/');
   if(!Object.hasOwn(p.files,entryName))throw denies();
   const directories=new Set();
   for(const [name,hash]of Object.entries(p.files)){
    if(!/^[A-Za-z0-9_@.+/-]+$/.test(name)||name.startsWith('/')||name.includes('\\')||
       name.length>1024||name.split('/').length>32||name.split('/').some(part=>!part||part==='.'||part==='..')||!hex(hash))throw denies();
    const parts=name.split('/');
    for(let i=1;i<parts.length;i++){directories.add(parts.slice(0,i).join('/'));if(directories.size>10000)throw denies();}
   }
   const descriptor=Object.freeze({root,entry,release:p.release,version:p.version,manifestDigest});
   // The native host must establish ACL/mount/loader isolation for the entire
   // dependency graph and Node bootstrap. A file scan cannot prevent TOCTOU or
   // restrict imports to this directory by itself. No approving default exists.
   if(await this.#current(p.release,p.version,manifestDigest,initial)!==true||await this.#immutable(descriptor)!==true)throw denies();
   fresh(this.#now());
   const found=new Map();let total=0,entries=0;
   const walk=async(directory)=>{
    // Stream directory entries: a forged installation must not allocate an
    // unbounded readdir array before we enforce the closed signed inventory.
    for await(const item of await opendir(directory)){
     if(++entries>20000)throw denies();
     const name=item.name;
     const path=join(directory,name),before=await lstat(path,{bigint:true});
     if(before.isSymbolicLink())throw denies();
     if(before.isDirectory()){
      if(!directories.has(relative(root,path).split(sep).join('/')))throw denies();
      await walk(path);continue;
     }
     const fileName=relative(root,path).split(sep).join('/');
     if(!before.isFile()||before.nlink!==1n||!Object.hasOwn(p.files,fileName)||before.size>512n*1024n*1024n||found.size>=10000)throw denies();
     total+=Number(before.size);if(total>2*1024*1024*1024)throw denies();
     const handle=await open(path,'r');
     try{
      if(identity(await handle.stat({bigint:true}))!==identity(before))throw denies();
      const hash=createHash('sha256');
      for await(const chunk of handle.createReadStream({autoClose:false})){hash.update(chunk);fresh(this.#now());}
      if(hash.digest('hex')!==p.files[fileName]||identity(await handle.stat({bigint:true}))!==identity(before)||
         identity(await lstat(path,{bigint:true}))!==identity(before))throw denies();
     }finally{await handle.close();}
     found.set(fileName,true);
    }
   };
   await walk(root);
   if(found.size!==Object.keys(p.files).length)throw denies();
   const now=this.#now();fresh(now);
   if(await this.#current(p.release,p.version,manifestDigest,now)!==true||await this.#immutable(descriptor)!==true)throw denies();
   fresh(this.#now());
   const receipt=Object.freeze({release:p.release,version:p.version,manifestDigest,entrySha256:p.files[entryName]});
   this.#receipts.set(receipt,{descriptor,issuedAt:p.issued_at,expiresAt:p.expires_at});
   return receipt;
  }catch{throw denies();}
 }
 async assertCurrent(receipt){
  try{
   const known=this.#receipts.get(receipt);if(!known)throw denies();
   const now=this.#now();if(!(known.issuedAt<=now&&now<known.expiresAt))throw denies();
   if(await this.#current(receipt.release,receipt.version,receipt.manifestDigest,now)!==true||
      await this.#immutable(known.descriptor)!==true)throw denies();
   const after=this.#now();if(!(now<=after&&after<known.expiresAt))throw denies();
   return true;
  }catch{throw denies();}
 }
}
