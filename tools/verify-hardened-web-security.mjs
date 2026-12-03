// Native-OS UI checks against a fresh copy of already transformed public assets.
// Test fixtures/dependency links are private and are not a deployable package.
import {readFile,mkdir,writeFile,cp,readdir,lstat,symlink,realpath} from 'node:fs/promises';
import {resolve,dirname,join,sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
const root=resolve(dirname(fileURLToPath(import.meta.url)),'..'),args=process.argv.slice(2),hash=b=>createHash('sha256').update(b).digest('hex');
if(args.length!==4||args[0]!=='--web'||args[2]!=='--output')throw Error('EXPLICIT_WEB_AND_FRESH_OUTPUT_REQUIRED');
const web=resolve(args[1]),output=resolve(args[3]);
for(const p of [web,dirname(output)])if(await realpath(p)!==p||!p.startsWith(join(root,'artifacts')+sep))throw Error('CANONICAL_ARTIFACT_PATH_REQUIRED');
await mkdir(output,{mode:0o700});
const inventory=JSON.parse(await readFile(join(web,'hardening-inventory.json'))),source=join(web,'wwwroot');
const components=join(output,'assembly/components'),target=join(components,'account-authentication-host/wwwroot');await mkdir(target,{recursive:true});
for(const [name,sha]of Object.entries(inventory.files)){
 const from=join(source,name),s=await lstat(from),data=await readFile(from);
 if(!s.isFile()||s.isSymbolicLink()||s.nlink!==1||hash(data)!==sha)throw Error('WEB_ARTIFACT_DRIFT');
 const dest=join(target,name);await mkdir(dirname(dest),{recursive:true});await writeFile(dest,data);
}
const ui=join(components,'wallet-ui-tests');await mkdir(ui);
for(const name of await readdir(join(root,'components/wallet-ui-tests')))if(name.endsWith('.mjs'))await cp(join(root,'components/wallet-ui-tests',name),join(ui,name));
await symlink(join(root,'components/wallet-ui-tests/node_modules'),join(ui,'node_modules'),'junction');
// Readable parity-test inputs only; these are never public web assets.
await mkdir(join(components,'account-authentication'));
for(const name of ['PlatformTradeFeePolicy.cs','RegistrationRiskPolicy.cs'])await cp(
 join(root,'components/account-authentication',name),join(components,'account-authentication',name));
const suites=['key-visibility','device-public-boundary','qr-error-redaction','shared-device-revocation','recovery-public-records','public-device-records','linked-ui-public-records','device-record-descriptors','recovery-descriptor-snapshot','qr-object-snapshots','host-record-snapshots','shared-record-snapshots','unshare-record-snapshots','native-context-loss','trading-pair-selection','transaction-history-native','venue-connections','trade-fee-disclosure','transactions','transaction-details','transaction-history-model','transaction-history-refresh','wallet-execution-context','wallet-execution-ui','registration-fee-consent'];
for(const name of suites){
 const result=spawnSync(process.execPath,[join(ui,name+'.mjs')],{cwd:join(output,'assembly'),encoding:'utf8',timeout:45000,maxBuffer:1024*1024});
 await writeFile(join(output,name+'.log'),(result.stdout??'')+(result.stderr??''));
 if(result.error||result.status!==0){await writeFile(join(output,'failure.json'),JSON.stringify({suite:name,status:result.status,code:result.error?.code??null}));throw Error('TRANSFORMED_PUBLIC_BOUNDARY_CHECK_FAILED: '+name);}
}
for(const [name,sha]of Object.entries(inventory.files))if(hash(await readFile(join(target,name)))!==sha||hash(await readFile(join(source,name)))!==sha)throw Error('POST_TEST_WEB_DRIFT');
const report={scope:'transformed-web-public-key-and-transaction-boundary-software-checks',node:process.version,os:process.platform,
 suitesPassed:suites,webObfuscatedModules:inventory.obfuscatedFiles.length,webFilesVerified:Object.keys(inventory.files).length,
 artifactSetDigest:inventory.artifactSetDigest,hardwareAcceptance:false,fixturesDistributed:false,privateKeyAbsenceProven:false,
 fullIdentifierObfuscation:false,productionReady:false,liveSigningEnabled:false};
await writeFile(join(output,'verification.json'),JSON.stringify(report,null,2)+'\n');
console.log(JSON.stringify({uiSuites:suites.length,webFilesVerified:report.webFilesVerified,productionReady:false}));
