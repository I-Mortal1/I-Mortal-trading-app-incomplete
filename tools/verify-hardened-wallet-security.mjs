// Private offline assembly of transformed web/agent code; no deployment/signing.
import {readFile,mkdir,readdir,lstat,writeFile,cp,symlink,realpath} from 'node:fs/promises';
import {resolve,dirname,join,sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {obfuscateJavaScript} from './release-hardening/obfuscate-javascript.mjs';
import {assertNoEmbeddedPrivateMaterial} from './release-hardening/embedded-private-material.mjs';
const root=resolve(dirname(fileURLToPath(import.meta.url)),'..'),hash=b=>createHash('sha256').update(b).digest('hex');
const args=process.argv.slice(2);
if(args.length!==6||args[0]!=='--agent'||args[2]!=='--web'||args[4]!=='--output')throw Error('EXPLICIT_CANDIDATE_PATHS_REQUIRED');
const [agent,web,output]=[args[1],args[3],args[5]].map(p=>resolve(p));
for(const path of [agent,web,dirname(output)])if(await realpath(path)!==path||!path.startsWith(join(root,'artifacts')+sep))throw Error('CANONICAL_PRIVATE_ARTIFACT_PATHS_REQUIRED');
await mkdir(output,{mode:0o700});
const ai=JSON.parse(await readFile(join(agent,'obfuscation-inventory.json'))),wi=JSON.parse(await readFile(join(web,'hardening-inventory.json')));
const sourcePins={};
for(const [name,sha]of Object.entries(ai.sources))sourcePins['components/local-trading-agent/'+name]=sha;
async function verify(){
 for(const [name,sha]of Object.entries(sourcePins))if(hash(await readFile(join(root,name)))!==sha)throw Error('SOURCE_DRIFT');
 for(const [base,inventory,part]of [[agent,ai,''],[web,wi,'wwwroot']])for(const [name,sha]of Object.entries(inventory.files)){
  const path=join(base,part,name),s=await lstat(path);
  if(!s.isFile()||s.isSymbolicLink()||s.nlink!==1||hash(await readFile(path))!==sha)throw Error('CANDIDATE_DRIFT');
 }
}
await verify();
const components=join(output,'assembly','components');await mkdir(components,{recursive:true});
const target=join(components,'local-trading-agent');await mkdir(target);
for(const name of [...Object.keys(ai.files),'obfuscation-inventory.json']){
 await mkdir(dirname(join(target,name)),{recursive:true});await cp(join(agent,name),join(target,name));
}
await cp(join(root,'components/local-trading-agent/tests'),join(target,'tests'),{recursive:true});
await symlink(join(root,'components/local-trading-agent/node_modules'),join(target,'node_modules'),'junction');
await mkdir(join(components,'account-authentication-host'));await cp(join(web,'wwwroot'),join(components,'account-authentication-host/wwwroot'),{recursive:true});
await mkdir(join(components,'exchange-cli-tools'));await cp(join(root,'components/exchange-cli-tools/tool-pins.json'),join(components,'exchange-cli-tools/tool-pins.json'));
// Private test inputs only: preserve actual CLI hash/realpath enforcement. The
// test injects its runner; no vendor CLI or live provider is executed here.
const cliPins=JSON.parse(await readFile(join(root,'components/exchange-cli-tools/tool-pins.json')));
for(const pin of Object.values(cliPins)){
 const rel='components/exchange-cli-tools/'+pin.entry,bytes=await readFile(join(root,rel));
 if(hash(bytes)!==pin.sha256)throw Error('PINNED_CLI_FIXTURE_DRIFT');
 sourcePins[rel]=pin.sha256;await mkdir(dirname(join(components,'exchange-cli-tools',pin.entry)),{recursive:true});
 await writeFile(join(components,'exchange-cli-tools',pin.entry),bytes);
}
// These six readable native source files are inspected by conformance tests,
// never loaded as runtime code or distributed with the hardened candidates.
for(const rel of ['components/account-authentication/PlatformTradeFeePolicy.cs',
 'components/account-authentication/RegistrationRiskPolicy.cs',
 'components/apple/Sources/IMortalBiometricLogin/TransactionApprovalKey.swift',
 'components/apple/Sources/IMortalBiometricLogin/RegistrationDeviceKey.swift',
 'components/android/src/main/kotlin/com/imortal/auth/TransactionApprovalKey.kt',
 'components/android/src/main/kotlin/com/imortal/auth/ChatTransactionBiometric.kt']){
 const bytes=await readFile(join(root,rel));sourcePins[rel]=hash(bytes);
 const dest=join(components,rel.slice('components/'.length));await mkdir(dirname(dest),{recursive:true});await writeFile(dest,bytes);
}
const wallet=join(components,'wallet-contracts');await mkdir(join(wallet,'custody'),{recursive:true});
await symlink(join(root,'components/wallet-contracts/node_modules'),join(wallet,'node_modules'),'junction');
const additional={};
for(const name of ['dex-session.mjs','dex-session-deployment.mjs','dex-session-receipt.mjs','permit-v2.mjs']){
 const rel='components/wallet-contracts/custody/'+name,data=await readFile(join(root,rel));assertNoEmbeddedPrivateMaterial(data);
 sourcePins[rel]=hash(data);const code=obfuscateJavaScript(data.toString(),rel);await writeFile(join(wallet,'custody',name),code);additional[name]=hash(code);
}
const ui=join(components,'wallet-ui-tests');await cp(join(root,'components/wallet-ui-tests'),ui,{recursive:true,filter:p=>!p.includes('node_modules')&&!p.includes('artifacts')});
await symlink(join(root,'components/wallet-ui-tests/node_modules'),join(ui,'node_modules'),'junction');
const suiteList=await readFile(join(root,'components/local-trading-agent/tests/run.mjs'),'utf8');
const suites=[...suiteList.matchAll(/\['([^']+\.test\.mjs)',(\d+)\]/g)],expected=suites.reduce((n,m)=>n+Number(m[2]),0);
const env={...process.env};delete env.IMORTAL_AGENT_SOURCE;delete env.IMORTAL_ONECLAW_TEST_MODULE;
const checked=spawnSync(process.execPath,['--test','--test-reporter=tap','--test-concurrency=4',...suites.map(m=>join(target,'tests',m[1]))],{cwd:target,env,encoding:'utf8',timeout:240000,maxBuffer:16*1024*1024});
const log=(checked.stdout??'')+(checked.stderr??'');await writeFile(join(output,'agent-tests.log'),log);
if(checked.error||checked.status!==0||!log.includes('# tests '+expected+'\n')||!/^# fail 0$/m.test(log)||!/^# skipped 0$/m.test(log))throw Error('TRANSFORMED_AGENT_ACCEPTANCE_FAILED');
const uiSuites=['key-visibility','device-public-boundary','qr-error-redaction','shared-device-revocation','recovery-public-records','public-device-records','linked-ui-public-records','device-record-descriptors','recovery-descriptor-snapshot','qr-object-snapshots','host-record-snapshots','shared-record-snapshots','unshare-record-snapshots','native-context-loss','trading-pair-selection','transaction-history-native','venue-connections','trade-fee-disclosure','transactions','transaction-details','transaction-history-model','transaction-history-refresh','wallet-execution-context','wallet-execution-ui','registration-fee-consent'];
for(const name of uiSuites){
 // Some suites resolve their default webroot from the project working directory;
 // keep them inside the private transformed assembly, never the readable source.
 const result=spawnSync(process.execPath,[join(ui,name+'.mjs')],{cwd:join(output,'assembly'),env,encoding:'utf8',timeout:45000,maxBuffer:1024*1024});
 await writeFile(join(output,'ui-'+name+'.log'),(result.stdout??'')+(result.stderr??''));
 if(result.error||result.status!==0)throw Error('TRANSFORMED_UI_ACCEPTANCE_FAILED: '+name);
}
await verify();
// These are a private test assembly with fixtures/dependency links, not a bundle.
const report={scope:'combined-transformed-web-agent-security-software-assembly',agentTests:expected,agentTestFiles:suites.length,
 uiSuites:uiSuites.length,agentTransformedModules:ai.transformed.length,webObfuscatedModules:wi.obfuscatedFiles.length,
 additionalTransformedHelpers:additional,sourceHashes:sourcePins,webArtifactSetDigest:wi.artifactSetDigest,
 artifactInputsVerified:true,dependenciesPackaged:false,fixturesDistributed:false,privateKeyAbsenceProven:false,
 fullIdentifierObfuscation:false,allPlatformsAccepted:false,productionReady:false,liveSigningEnabled:false};
await writeFile(join(output,'verification.json'),JSON.stringify(report,null,2)+'\n');
console.log(JSON.stringify({agentTests:expected,uiSuites:uiSuites.length,webObfuscatedModules:wi.obfuscatedFiles.length,productionReady:false}));
