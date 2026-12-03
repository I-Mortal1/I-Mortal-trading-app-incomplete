import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
// I_Mortal legacy aggregate is not a qualified isolated diagnostic scope.
// It includes key-bearing fixtures; no caller flag may authorize this runner.
// Use independently reviewed sealed public diagnostics until native acceptance.
throw Error('I_MORTAL_LEGACY_AGGREGATE_TEST_SCOPE_UNQUALIFIED');
for(const file of ['provisioning.test.mjs','tee-provisioning.test.mjs','mixed-tee-provisioning.test.mjs']){
 const result=spawnSync(process.execPath,[fileURLToPath(new URL(file,import.meta.url))],
  {encoding:'utf8',timeout:120000,maxBuffer:4*1024*1024});
 process.stdout.write(result.stdout??'');process.stderr.write(result.stderr??'');
 if(result.error||result.status!==0||!/^ℹ tests [1-9][0-9]*$/m.test(result.stdout))
  throw Error('Wallet provisioning checks failed: '+file+' ('+(result.error?.code??result.status)+')');
}
