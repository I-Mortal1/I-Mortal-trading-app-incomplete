// Release transformation only. Never signs, provisions or approves a TEE workload.
import {transform,version} from 'esbuild';
import {readFile,writeFile,mkdir,readdir,lstat,realpath,rename,rm,mkdtemp} from 'node:fs/promises';
import {resolve,relative,join,extname,sep} from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {obfuscateJavaScript,obfuscatorVersion} from './obfuscate-javascript.mjs';
import {assertNoEmbeddedPrivateMaterial} from './embedded-private-material.mjs';
import {assertProductionMemberName,assertNoDiagnosticAssetContent} from './production-member-policy.mjs';
import {readPublicAssetSnapshot} from './public-asset-snapshot.mjs';
const pin='0.28.2';
const allowed=new Set(['.html','.js','.mjs','.css','.json','.png','.jpg','.jpeg','.svg','.mp4','.avi','.woff2','.txt']);
const maximumWebEntries=20000,maximumWebDepth=32,maximumWebBytes=512n*1024n*1024n;
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const within=(a,b)=>b===a||b.startsWith(a+sep);
async function directory(path){const p=resolve(path);if(await realpath(p)!==p||!(await lstat(p)).isDirectory())throw Error('REAL_DIRECTORY_REQUIRED');return p;}
export async function buildWeb(options){
 throw Error('I_Mortal_PREBUILD_SECURITY_DENIED');
 const {source,output}=options;
 if(version!==pin)throw Error('PINNED_ESBUILD_REQUIRED');
 const src=await directory(source),out=resolve(output);
 if(within(src,out)||within(out,src))throw Error('SEPARATE_RELEASE_DIRECTORY_REQUIRED');
 await directory(resolve(out,'..'));
 // Output must be fresh. Never edits readable source or an existing release.
 await mkdir(out,{mode:0o700});
 try{
   const web=join(out,'wwwroot');await mkdir(web);const files={},obfuscatedFiles=[],seenPaths=new Set();let inputCodeBytes=0,outputCodeBytes=0,count=0,entries=0,totalBytes=0n;
  async function walk(dir,name=''){
   for(const item of (await readdir(dir)).sort()){
    if(item.startsWith('.')||!/^[A-Za-z0-9_ .()+@-]+$/.test(item))throw Error('UNEXPECTED_PUBLIC_ASSET_NAME');
    const input=join(dir,item),rel=name?name+'/'+item:item,dest=join(web,rel);
    if(++entries>maximumWebEntries||rel.split('/').length>maximumWebDepth)throw Error('WEB_ASSET_TREE_BOUNDS');
    assertProductionMemberName(rel);
    if(/^(?:appsettings|secrets|credentials)(?:[.-]|$)/i.test(item))throw Error('UNEXPECTED_PUBLIC_ASSET');
    const portablePath=rel.toLowerCase();
    if(seenPaths.has(portablePath))throw Error('WEB_ASSET_PATH_COLLISION');
    seenPaths.add(portablePath);
    const stat=await lstat(input,{bigint:true});
    if(stat.isSymbolicLink()||stat.nlink>1&&!stat.isDirectory())throw Error('LINKED_ASSET_REJECTED');
    if(stat.isDirectory()){await mkdir(dest);await walk(input,rel);continue;}
    const cachedIcon=/^market\/icons\/[a-f0-9]{64}$/.test(rel);
    if(!stat.isFile()||(!allowed.has(extname(item).toLowerCase())&&!cachedIcon)||stat.size>256*1024*1024)throw Error('UNEXPECTED_PUBLIC_ASSET');
    totalBytes+=stat.size;
    if(totalBytes>maximumWebBytes)throw Error('WEB_ASSET_TREE_BOUNDS');
    const assetBytes=await readPublicAssetSnapshot(input,stat);
    assertNoDiagnosticAssetContent(assetBytes);
    if(cachedIcon){const header=assetBytes;if(!header.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10]))&&!(header[0]===255&&header[1]===216&&header[2]===255))throw Error('NON_IMAGE_CACHED_ICON_REJECTED');}
    const ext=extname(item).toLowerCase();
    if(['.js','.mjs','.json','.html','.css'].includes(ext))assertNoEmbeddedPrivateMaterial(assetBytes,{json:ext==='.json'});
    const ownCode=['.js','.mjs','.css'].includes(ext)&&!rel.startsWith('vendor/');
    if(ext==='.html'){
     const html=assetBytes.toString('utf8');
     // Fail rather than silently ship an executable inline-script bypass.
     // Rejecting ambiguous markup is deliberate; move behavior into modules.
     for(const match of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)){
      if(match[2].trim()&&!/\btype\s*=\s*["']application\/(?:ld\+)?json["']/i.test(match[1]))throw Error('INLINE_SCRIPT_REQUIRES_EXTERNAL_MODULE');
     }
     if(/\son[a-z]+\s*=|javascript\s*:/i.test(html))throw Error('INLINE_HANDLER_REQUIRES_EXTERNAL_MODULE');
    }
    if(ownCode){
     const bytes=assetBytes;
     if(/[#@]\s*sourceMappingURL\s*=/.test(bytes.toString('utf8')))throw Error('PUBLIC_SOURCE_MAP_REJECTED');
     // No bundling/property mangling/eval wrappers/console removal: native
     // message names, exports, selectors and observable behavior are preserved.
     const r=await transform(bytes.toString('utf8'),{loader:ext==='.css'?'css':'js',target:'es2022',
      minifyWhitespace:true,minifyIdentifiers:ext==='.css',minifySyntax:true,keepNames:true,
      sourcemap:false,legalComments:'eof',charset:'utf8',treeShaking:false});
     if(r.warnings.length)throw Error('MINIFIER_WARNING_REQUIRES_REVIEW');
     if(/[#@]\s*sourceMappingURL\s*=/.test(r.code))throw Error('PUBLIC_SOURCE_MAP_REJECTED');
     const code=ext==='.css'?r.code:obfuscateJavaScript(r.code,rel);
     if(ext!=='.css')obfuscatedFiles.push(rel);
     await writeFile(dest,code);inputCodeBytes+=bytes.length;outputCodeBytes+=Buffer.byteLength(code);count++;
    }else{
     if(['.js','.mjs','.css','.html'].includes(ext)&&/[#@]\s*sourceMappingURL\s*=/.test(assetBytes.toString('utf8')))throw Error('PUBLIC_SOURCE_MAP_REJECTED');
     await writeFile(dest,assetBytes);
    }
    files[rel]=sha(await readFile(dest));
   }
  }
  await walk(src);
   const report={protocol:'imortal-web-hardening-inventory-v2',tool:{name:'esbuild',version},
    obfuscator:{name:'javascript-obfuscator',version:obfuscatorVersion},obfuscatedFiles,
   transformedFiles:count,inputCodeBytes,outputCodeBytes,files,
   artifactSetDigest:sha(JSON.stringify(files)),sourceMapsPublished:false,
   signingPerformed:false,workloadAttested:false,productionReady:false,liveSigningEnabled:false};
  await writeFile(join(out,'hardening-inventory.json'),JSON.stringify(report,null,2)+'\n');
  return report;
 }catch(e){await rm(out,{recursive:true,force:true});throw e;}
}
export async function hardenPublishedWebroot(publishRoot){
 throw Error('I_Mortal_PREBUILD_SECURITY_DENIED');
 const root=await directory(publishRoot),web=join(root,'wwwroot');await directory(web);
 // Work in a private sibling directory, never serve partially transformed files.
 const holder=await mkdtemp(join(root,'.imortal-hardening-'));
 const stage=join(holder,'release'),backup=join(holder,'original');
 const inventory=join(root,'web-hardening-inventory.json'),inventoryBackup=join(holder,'original-inventory.json');
 let moved=false,replaced=false,preserveRecovery=false,backupMoveAttempted=false,inventoryMoveAttempted=false,hadInventory=false;
 try{
  let priorInventory;
  try{priorInventory=await lstat(inventory,{bigint:true});}
  catch(error){if(error.code!=='ENOENT')throw error;}
  if(priorInventory){
   if(priorInventory.size>8n*1024n*1024n)throw Error('WEB_INVENTORY_BOUNDS');
   const bytes=await readPublicAssetSnapshot(inventory,priorInventory);
   await writeFile(inventoryBackup,bytes,{flag:'wx'});hadInventory=true;
  }
  const report=await buildWeb({source:web,output:stage});
  backupMoveAttempted=true;
  await rename(web,backup);moved=true;
  await rename(join(stage,'wwwroot'),web);replaced=true;
  inventoryMoveAttempted=true;
  await rename(join(stage,'hardening-inventory.json'),inventory);
  return report;
 }catch(e){
  if(backupMoveAttempted&&!moved){
   preserveRecovery=true;
   throw Error('WEBROOT_ROLLBACK_REQUIRES_RECOVERY');
  }
  if(moved){
   try{
    // Keep both versions recoverable until the original is restored. Never
    // recursively delete the installed tree before a rollback can complete.
    if(replaced)await rename(web,join(holder,'rejected-wwwroot'));
    await rename(backup,web);
    if(inventoryMoveAttempted){
     let currentInventory;
     try{currentInventory=await lstat(inventory);}
     catch(error){if(error.code!=='ENOENT')throw error;}
     if(currentInventory)await rename(inventory,join(holder,'rejected-inventory.json'));
     if(hadInventory)await rename(inventoryBackup,inventory);
    }
   }catch{
    preserveRecovery=true;
    throw Error('WEBROOT_ROLLBACK_REQUIRES_RECOVERY');
   }
  }
  throw e;
 }finally{if(!preserveRecovery)await rm(holder,{recursive:true,force:true});}
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 try{
  const args=process.argv.slice(2);let result;
  if(args.length===2&&args[0]==='--publish-root')result=await hardenPublishedWebroot(args[1]);
  else if(args.length===4&&args[0]==='--source'&&args[2]==='--output')result=await buildWeb({source:args[1],output:args[3]});
  else throw Error('USAGE: --source WEBROOT --output FRESH_DIRECTORY | --publish-root PUBLISH_DIRECTORY');
  console.log(JSON.stringify({transformedFiles:result.transformedFiles,inputCodeBytes:result.inputCodeBytes,outputCodeBytes:result.outputCodeBytes,artifactSetDigest:result.artifactSetDigest,signingPerformed:false,productionReady:false}));
 }catch(e){console.error('Release hardening failed:',e.message);process.exitCode=1;}
}
