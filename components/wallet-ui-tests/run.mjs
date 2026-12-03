import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
// I_Mortal unqualified aggregate inherits ambient environment and starts children.
// Use separately reviewed sealed UI diagnostics with explicit public inputs and
// bounded, cleared environments; no argument or environment override admits this.
throw Error('I_MORTAL_LEGACY_AGGREGATE_TEST_SCOPE_UNQUALIFIED');
const files=['trading-pair-selection','dex-market-discovery','transaction-history-refresh','transaction-history-model','transaction-history-native','transaction-details','venue-connections','recovery-display-reset','recovery-local-expiry','recovery-request-binding','device-helper-abort','recovery-verification-race','device-commit-session','device-recovery-context','bankr-context-reset','native-context-loss','automatic-qr-verification','account-recovery','platform-counters','performance-accounting','registration-fee-consent','trade-fee-disclosure','test','transactions','coin-detail','coin-history','dropdowns','send-qr','token-logos','send-scanner','networks','bot-connect','estimates','live-prices','market-dedup','market-search','network-stream','wallet-execution','wallet-execution-ui','bankr-access-notice','bankr-account','bankr-chat','bankr-club','bankr-credits','bankr-keyboard','coin-data'];
files.push('network-directory-fallback','inference-markets','inference-accounts','demo-fetch-boundary','host-device-pairing','host-record-snapshots','shared-custody-linking','shared-record-snapshots','shared-device-revocation','unshare-record-snapshots','protected-device-linking','device-public-boundary','linked-ui-public-records','recovery-public-records','device-operation-guard','device-method-slots','recovery-method-slots','unshare-provider-guard','link-provider-guard','device-list-snapshots','device-manager-method-pins','device-manager-inflight','device-camera-generation','device-camera-frame-errors','device-qr-completion-expiry','device-scanned-qr-expiry','auth-session-recheck');
files.push('wallet-route-quote','wallet-execution-context','wallet-sell','qr-error-redaction','device-manager-reply-snapshots','recovery-descriptor-snapshot','device-record-descriptors','public-device-records','linked-access-descriptors','qr-object-snapshots','device-metadata-abort');
const jobs=files.map(file=>({file:file+'.mjs',native:false}));jobs.push({file:'bankr-account.mjs',native:true});
const startAt=process.argv[2];
if(startAt&&!files.includes(startAt))throw Error('Unknown UI suite');
const selected=startAt?jobs.slice(jobs.findIndex(job=>job.file===startAt+'.mjs')):jobs;
const failed=[];
for(const {file,native} of selected){
 console.log(`UI suite: ${file}${native?' (native fixture)':''}`);
 const result=spawnSync(process.execPath,[fileURLToPath(new URL(file,import.meta.url))],{encoding:'utf8',timeout:90000,maxBuffer:4*1024*1024,env:{...process.env,IMORTAL_TEST_NATIVE:native?'1':'0'}});
 process.stdout.write(result.stdout??'');process.stderr.write(result.stderr??'');
 if(result.error||result.status!==0)failed.push(`${file}${native?' (native fixture)':''}: ${result.error?.code??result.status}`);
}
if(failed.length)throw Error('UI suites failed: '+failed.join(', '));
console.log(`${selected.length} ${startAt?'selected':'complete-set'} wallet UI suites completed successfully. Browser/hardware acceptance is separate.`);
