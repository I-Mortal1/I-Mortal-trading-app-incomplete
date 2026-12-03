// Fresh offline protected-broker candidate, NEVER an agent/model worker image.
import {readFile,writeFile,mkdir,readdir,lstat,realpath,rm} from 'node:fs/promises';
import {resolve,join,sep} from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {obfuscateJavaScript,obfuscatorVersion} from './obfuscate-javascript.mjs';
import {assertNoEmbeddedPrivateMaterial} from './embedded-private-material.mjs';
import {requireProtectedBrokerBuildRole,protectedBrokerBuildClassification} from './I_Mortal-runtime-build-role.mjs';
import brokerDependencies from './I_Mortal-broker-dependencies.json' with {type:'json'};
import {brokerImporters,relocateBrokerImport} from './I_Mortal-broker-import-relocation.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex');
export async function hardenAgent(options){
 throw Error('I_Mortal_PREBUILD_SECURITY_DENIED');
 const {source,output,runtimeRole}=options;
 requireProtectedBrokerBuildRole(runtimeRole);
 const src=resolve(source),out=resolve(output);
 if(await realpath(src)!==src||await realpath(resolve(out,'..'))!==resolve(out,'..'))throw Error('CANONICAL_PATHS_REQUIRED');
 if(src===out||out.startsWith(src+sep)||src.startsWith(out+sep))throw Error('SEPARATE_OUTPUT_REQUIRED');
 await mkdir(out,{mode:0o700});
 try{
  const files={},sources={},transformed=[];
  async function copy(relative,code=false,from=join(src,relative),expectedHash){
   const stat=await lstat(from);
   if(await realpath(from)!==from)throw Error('CANONICAL_PATHS_REQUIRED');
   if(!stat.isFile()||stat.isSymbolicLink()||stat.nlink!==1)throw Error('REGULAR_UNLINKED_INPUT_REQUIRED');
   const input=await readFile(from);assertNoEmbeddedPrivateMaterial(input,{json:relative.endsWith('.json')});sources[relative]=hash(input);
   if(expectedHash!==undefined&&sources[relative]!==expectedHash)throw Error('BROKER_DEPENDENCY_SOURCE_MISMATCH');
   const source=code?relocateBrokerImport(relative,input.toString()):null;
   if(code&&/[#@]\s*sourceMappingURL\s*=/.test(source))throw Error('SOURCE_MAP_REJECTED');
   let bytes=code?obfuscateJavaScript(source,relative):input;
   if(relative==='package.json'){
    // Root npm hooks/CLI entries are operator conveniences, not runtime ports.
    const metadata=JSON.parse(input.toString());
    if(!metadata||typeof metadata!=='object'||Array.isArray(metadata))throw Error('PUBLIC_PACKAGE_METADATA_REQUIRED');
    metadata.scripts={};delete metadata.bin;
    bytes=Buffer.from(JSON.stringify(metadata,null,2)+'\n');
   }
   await writeFile(join(out,relative),bytes);files[relative]=hash(bytes);
   if(code)transformed.push(relative);
  }
  for(const name of ['package.json','package-lock.json','inclusive-trade-fee-plan.json'])await copy(name);
  for(const dir of ['src','scripts','config']){
   if((await lstat(join(src,dir))).isSymbolicLink())throw Error('LINKED_DIRECTORY_REJECTED');
   await mkdir(join(out,dir));
   for(const name of (await readdir(join(src,dir))).sort()){
    if(dir==='scripts'&&['kraken-paper-check.mjs','exchange-readiness.mjs'].includes(name))continue;
    if(dir==='scripts'&&!name.endsWith('.mjs')){
     // Only these reviewed, non-distributed operator inputs may be omitted.
     // New JS/Python/native workers must not disappear from release coverage.
     if(['configure-bankr.py','configure-oneclaw.py','install-kraken-cli.py','__pycache__'].includes(name))continue;
     throw Error('UNREVIEWED_SCRIPT_INPUT');
    }
    if(dir==='scripts'&&!['native-worker.mjs','agent-trading-worker.mjs'].includes(name))throw Error('UNREVIEWED_RUNTIME_SCRIPT_INPUT');
    if(dir==='config'&&!['oneclaw-bootstrap-template.json','native-execution-policy.json','wallet-deployment-template.json'].includes(name))throw Error('UNREVIEWED_RUNTIME_CONFIGURATION');
    if(!/^[a-zA-Z0-9_-]+\.(mjs|json)$/.test(name))throw Error('UNEXPECTED_RUNTIME_INPUT');
    await copy(dir+'/'+name,name.endsWith('.mjs'));
   }
  }
  const memberNames=['dex-session-deployment.mjs','dex-session.mjs','eravm-code-review.mjs','tool-pins.json'];
  if(Object.keys(brokerDependencies).length!==memberNames.length||
     memberNames.some(name=>!Object.hasOwn(brokerDependencies,name)||!/^[a-f0-9]{64}$/.test(brokerDependencies[name]))||
     brokerImporters.some(name=>!Object.hasOwn(files,name)))throw Error('BROKER_DEPENDENCY_ROSTER_REQUIRED');
  await mkdir(join(out,'src','dependencies'));
  for(const name of memberNames){
   const directory=name==='tool-pins.json'?'exchange-cli-tools':'wallet-contracts/custody';
   await copy('src/dependencies/'+name,name.endsWith('.mjs'),join(src,'..',directory,name),brokerDependencies[name]);
  }
  const report={scope:'offline-node-runtime-obfuscation-candidate',...protectedBrokerBuildClassification,
   tool:'javascript-obfuscator',version:obfuscatorVersion,
   files,sources,transformed,operatorPythonScriptsIncluded:false,operatorDiagnosticScriptsIncluded:false,
   packageCommandHooksIncluded:false,dependenciesIncluded:false,
   runtimeTestsPassed:false,releaseApproved:false,productionReady:false,liveSigningEnabled:false};
  await writeFile(join(out,'obfuscation-inventory.json'),JSON.stringify(report,null,2)+'\n');
  return report;
 }catch(error){await rm(out,{recursive:true,force:true});throw error;}
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 const args=process.argv.slice(2);
 if(args.length!==6||args[0]!=='--source'||args[2]!=='--output'||args[4]!=='--runtime-role')throw Error('Expected --source DIR --output FRESH_DIR --runtime-role protected-broker');
 const report=await hardenAgent({source:args[1],output:args[3],runtimeRole:args[5]});
 console.log(JSON.stringify({transformed:report.transformed.length,releaseApproved:false}));
}
