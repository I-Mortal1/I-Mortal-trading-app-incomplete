// I_Mortal private operator fixtures; never app/model process capabilities.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
const files=['native-worker.mjs','agent-trading-worker.mjs'].map(name=>new URL('../scripts/'+name,import.meta.url));
test('retired launchers reject argv without credential or configuration access',()=>{
 for(const file of files)for(const value of ['--help',process.platform==='win32'?'C:\\I_Mortal_PUBLIC_FIXTURE.json':'/I_Mortal_PUBLIC_FIXTURE.json']){
  const result=spawnSync(process.execPath,[fileURLToPath(file),value],{env:{},encoding:'utf8',timeout:5000,stdio:['ignore','pipe','pipe']});
  assert.equal(result.error,undefined);assert.equal(result.status,1);assert.equal(result.stdout,'');
  assert.equal(result.stderr,'NATIVE_IMMUTABLE_LAUNCHER_REQUIRED\n');
 }
});
test('retired launchers contain only a fixed denial and no capability acquisition',()=>{
 for(const file of files){
  const code=readFileSync(file,'utf8').split(/\r?\n/).filter(line=>!line.trimStart().startsWith('//')).join('\n').trim();
  assert.equal(code,"process.stderr.write('NATIVE_IMMUTABLE_LAUNCHER_REQUIRED\\n');\nprocess.exitCode=1;");
 }
});
