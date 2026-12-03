// Offline test assembly; never installs, enrolls credentials or enables execution.
import {readFile,mkdir,readdir,cp,symlink,writeFile,lstat,realpath} from 'node:fs/promises';
import {resolve,dirname,relative,sep,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {hardenAgent} from './release-hardening/harden-agent.mjs';
const root=resolve(dirname(fileURLToPath(import.meta.url)),'..');
if(process.argv.length!==4||process.argv[2]!=='--output')throw Error('EXPLICIT_FRESH_OUTPUT_REQUIRED');
const output=resolve(process.argv[3]),artifacts=join(root,'artifacts');
if(!output.startsWith(artifacts+sep)||await realpath(dirname(output))!==dirname(output))throw Error('CANONICAL_ARTIFACT_OUTPUT_REQUIRED');
await mkdir(output,{mode:0o700});
const components=join(output,'assembly','components');
await mkdir(join(components,'account-authentication-host','wwwroot'),{recursive:true});
const original=join(root,'components','local-trading-agent'),agent=join(components,'local-trading-agent');
const inventory=await hardenAgent({source:original,output:agent,runtimeRole:'protected-broker'});
if(inventory.runtimeRole!=='protected-broker'||inventory.agentOrModelMountAllowed!==false||inventory.operativePolicyExclusionVerified!==false||inventory.independentRuntimeAdmissionAccepted!==false)throw Error('PROTECTED_BROKER_CLASSIFICATION_REQUIRED');
const packagedMetadataBytes=await readFile(join(agent,'package.json'));
const packagedMetadata=JSON.parse(packagedMetadataBytes.toString('utf8'));
if(!packagedMetadata.scripts||typeof packagedMetadata.scripts!=='object'||Array.isArray(packagedMetadata.scripts)||Object.keys(packagedMetadata.scripts).length||Object.hasOwn(packagedMetadata,'bin'))throw Error('BROKER_COMMAND_FREE_PACKAGE_REQUIRED');
if(createHash('sha256').update(packagedMetadataBytes).digest('hex')!==inventory.files['package.json'])throw Error('BROKER_PACKAGE_METADATA_HASH_MISMATCH');
if(Object.keys(inventory.files).some(name=>name.startsWith('scripts/')&&!['scripts/native-worker.mjs','scripts/agent-trading-worker.mjs'].includes(name)))throw Error('BROKER_OPERATOR_SCRIPT_EXCLUDED_REQUIRED');
const sha=bytes=>createHash('sha256').update(bytes).digest('hex'),extraSources={};
const web='components/account-authentication-host/wwwroot';
for(const name of (await readdir(join(root,web))).filter(n=>/\.(mjs|json)$/.test(n))){
 const path=join(root,web,name),stat=await lstat(path);
 if(!stat.isFile()||stat.isSymbolicLink()||stat.nlink!==1)throw Error('REGULAR_SHARED_INPUT_REQUIRED');
 const data=await readFile(path);extraSources[web+'/'+name]=sha(data);
 await writeFile(join(components,'account-authentication-host','wwwroot',name),data);
}
await cp(join(original,'tests'),join(agent,'tests'),{recursive:true,filter:path=>!path.includes('node_modules')&&!path.endsWith('.log')});
const toolPins='components/exchange-cli-tools/tool-pins.json';
await mkdir(join(components,'exchange-cli-tools'));
const toolPinBytes=await readFile(join(root,toolPins));extraSources[toolPins]=sha(toolPinBytes);
await writeFile(join(components,'exchange-cli-tools','tool-pins.json'),toolPinBytes);
// Private test-only dependency reference; dependencies are not packaged/approved.
await symlink(join(original,'node_modules'),join(agent,'node_modules'),'junction');
const names=['platform-dex-connections.test.mjs','onboarding.test.mjs','trading-delegation.test.mjs','service.test.mjs'];
const expectedTests=82;
const environment={...process.env};delete environment.IMORTAL_AGENT_SOURCE;
const checked=spawnSync(process.execPath,['--test','--test-reporter=tap',...names.map(n=>join(agent,'tests',n))],{cwd:agent,env:environment,encoding:'utf8',timeout:60000});
const log=(checked.stdout??'')+(checked.stderr??'');await writeFile(join(output,'tests.log'),log);
if(checked.error||checked.status!==0||!new RegExp(`^# tests ${expectedTests}$`,'m').test(log)||!new RegExp(`^# pass ${expectedTests}$`,'m').test(log)||!/^# fail 0$/m.test(log)||!/^# skipped 0$/m.test(log))throw Error('TRANSFORMED_PLATFORM_DEX_ACCEPTANCE_FAILED');
for(const [path,expected]of Object.entries(inventory.sources))if(sha(await readFile(join(original,path)))!==expected)throw Error('AGENT_SOURCE_DRIFT');
for(const [path,expected]of Object.entries(inventory.files))if(sha(await readFile(join(agent,path)))!==expected)throw Error('TRANSFORMED_ARTIFACT_DRIFT');
for(const [path,expected]of Object.entries(extraSources))if(sha(await readFile(join(root,path)))!==expected)throw Error('SHARED_SOURCE_DRIFT');
const report={scope:'transformed-first-party-agent-private-software-test-assembly',obfuscatorVersion:inventory.version,
 runtimeRole:inventory.runtimeRole,agentOrModelMountAllowed:false,independentRuntimeAdmissionAccepted:false,
 transformedModules:inventory.transformed.length,testsPassed:expectedTests,failures:0,skipped:0,sourceHashes:inventory.sources,artifactHashes:inventory.files,
 sharedUntransformedSources:extraSources,dependenciesIncluded:false,dependenciesApproved:false,hardwareAcceptance:false,
 productionInstalled:false,fullIdentifierObfuscation:false,providerRegistryDeployed:false,productionReady:false,liveSigningEnabled:false};
await writeFile(join(output,'verification.json'),JSON.stringify(report,null,2)+'\n');
console.log(JSON.stringify({scope:report.scope,transformedModules:report.transformedModules,testsPassed:report.testsPassed,productionReady:false}));
