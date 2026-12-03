// Execute focused tests against a fresh transformed runtime. Never deploys.
import {readFile,writeFile,realpath,mkdir} from 'node:fs/promises';
import {resolve,join,sep} from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
const root=fileURLToPath(new URL('../',import.meta.url)),source=join(root,'components','local-trading-agent');
const [candidateArg,outputArg]=process.argv.slice(2);
if(!candidateArg||!outputArg)throw Error('CANDIDATE_AND_FRESH_OUTPUT_REQUIRED');
const candidate=resolve(candidateArg),output=resolve(outputArg);
if(await realpath(candidate)!==candidate||!output.startsWith(join(root,'artifacts')+sep))throw Error('CANONICAL_PRIVATE_ARTIFACT_REQUIRED');
const inventory=JSON.parse(await readFile(join(candidate,'obfuscation-inventory.json')));
const sha=v=>createHash('sha256').update(v).digest('hex');
async function verify(){for(const [name,hash] of Object.entries(inventory.sources))if(sha(await readFile(join(source,name)))!==hash)throw Error('SOURCE_DRIFT');for(const [name,hash] of Object.entries(inventory.files))if(sha(await readFile(join(candidate,name)))!==hash)throw Error('CANDIDATE_DRIFT');}
await verify();await mkdir(output,{mode:0o700});
const trace=join(output,'loaded.jsonl'),loader=join(output,'loader.mjs');
await writeFile(trace,'');
await writeFile(loader,`
import {appendFileSync} from 'node:fs';
const source=${JSON.stringify(pathToFileURL(source+sep).href)},candidate=${JSON.stringify(pathToFileURL(candidate+sep).href)},trace=${JSON.stringify(trace)};
const files=new Set(${JSON.stringify(Object.keys(inventory.files))});
export async function resolve(specifier,context,next){
 if(context.parentURL?.startsWith(candidate))context={...context,parentURL:source+context.parentURL.slice(candidate.length)};
 const result=await next(specifier,context);
 if(result.url.startsWith(source)){
  const suffix=result.url.slice(source.length),name=decodeURIComponent(suffix.split(/[?#]/)[0]);
  if(name.startsWith('src/')||name.startsWith('scripts/')){
   if(!files.has(name))throw Error('UNTRANSFORMED_APPLICATION_IMPORT');
   return {...result,url:candidate+suffix};
  }
 }
 return result;
}
export async function load(url,context,next){if(url.startsWith(candidate))appendFileSync(trace,JSON.stringify(decodeURIComponent(url.slice(candidate.length).split(/[?#]/)[0]))+'\\n');return next(url,context);}
`);
const registration='import {register} from "node:module";register('+JSON.stringify(pathToFileURL(loader).href)+');';
const tests=['model-content-inspection','bankr-conversation','bankr-chat','prompt-injection-boundary','llm-credential-boundary','wallet-key-encoding-boundary','native-worker'];
const run=spawnSync(process.execPath,['--import','data:text/javascript,'+encodeURIComponent(registration),'--test','--test-reporter=tap',...tests.map(n=>join(source,'tests',n+'.test.mjs'))],{cwd:source,encoding:'utf8',timeout:90000,maxBuffer:8*1024*1024});
await writeFile(join(output,'tests.log'),(run.stdout??'')+(run.stderr??''));
const loaded=[...new Set((await readFile(trace,'utf8')).trim().split('\n').filter(Boolean).map(s=>JSON.parse(s)))].sort();
const required=['model-content-inspection','bankr-conversation','bankr-chat','native-worker'].map(n=>'src/'+n+'.mjs');
const passed=run.status===0&&/# tests 63\b/.test(run.stdout)&&/# fail 0\b/.test(run.stdout)&&/# skipped 0\b/.test(run.stdout)&&required.every(n=>loaded.includes(n));
await verify();
const report={scope:'focused-transformed-node-inspection-tests',tests:63,passed,loaded,sourceFallbackForRuntimeAllowed:false,
 firstPartyRuntimeTransformed:true,frontendCatalogAndDependenciesTransformed:false,fullIdentifierObfuscation:false,
 productionReady:false,liveSigningEnabled:false};
await writeFile(join(output,'verification.json'),JSON.stringify(report,null,2)+'\n');
console.log(JSON.stringify({passed,tests:63,transformedModulesLoaded:loaded.length}));
if(!passed)process.exitCode=1;
