import test from 'node:test';import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';import {join} from 'node:path';import {tmpdir} from 'node:os';
import {writeFileSync,readFileSync,rmSync,statSync,chmodSync,mkdirSync,existsSync,symlinkSync,linkSync,renameSync} from 'node:fs';
import {mkdtempSync,windowsFixture} from './private-temp.mjs';
import {InferenceUsageStore} from '../src/inference-usage-store.mjs';
const denied=/^Error: PRIVATE_INFERENCE_STORE_REQUIRED$/;
function fixture(run){const root=mkdtempSync(join(tmpdir(),'imortal-inference-path-')),key=randomBytes(32);try{return run(root,key,path=>new InferenceUsageStore({path,storageKey:key}));}finally{key.fill(0);rmSync(root,{recursive:true,force:true});}}
function share(path){if(process.platform==='win32')return windowsFixture('share-read',path);chmodSync(path,statSync(path).isDirectory()?0o755:0o644);return statSync(path).mode&0o777;}
const permissions=path=>process.platform==='win32'?windowsFixture('snapshot',path):statSync(path).mode&0o777;

test('orphan usage sidecar links deny before database creation',()=>fixture((root,key,open)=>{
 const path=join(root,'usage.db'),target=join(root,'absent-public-target');
 for(const suffix of ['-wal','-shm','-journal']){
  symlinkSync(target,path+suffix);assert.throws(()=>open(path),denied);
  assert.equal(existsSync(path),false);assert.equal(existsSync(target),false);rmSync(path+suffix);
 }
}));

test('private usage store creates reopens and closes idempotently',()=>fixture((root,key,open)=>{const path=join(root,'usage.db');let store=open(path);store.close();store.close();store=open(path);store.close();if(process.platform!=='win32')assert.equal(statSync(path).mode&0o077,0);}));
test('symlink usage database cannot modify the target',()=>fixture((root,key,open)=>{const target=join(root,'target'),path=join(root,'usage.db');writeFileSync(target,'unchanged',{mode:0o600});symlinkSync(target,path);assert.throws(()=>open(path),denied);assert.equal(readFileSync(target,'utf8'),'unchanged');}));
test('hardlinked usage database cannot modify the target',()=>fixture((root,key,open)=>{const target=join(root,'target'),path=join(root,'usage.db');writeFileSync(target,'unchanged',{mode:0o600});linkSync(target,path);assert.throws(()=>open(path),denied);assert.equal(readFileSync(target,'utf8'),'unchanged');}));
test('symlink sidecars deny before SQLite touches the target',()=>fixture((root,key,open)=>{const path=join(root,'usage.db'),target=join(root,'target');writeFileSync(path,'',{mode:0o600});writeFileSync(target,'unchanged',{mode:0o600});for(const suffix of ['-wal','-shm','-journal']){symlinkSync(target,path+suffix);assert.throws(()=>open(path),denied);assert.equal(readFileSync(target,'utf8'),'unchanged');rmSync(path+suffix);}}));
test('shared usage file denies without changing permissions or content',()=>fixture((root,key,open)=>{const path=join(root,'usage.db');writeFileSync(path,'',{mode:0o600});const before=share(path);assert.throws(()=>open(path),denied);assert.equal(permissions(path),before);assert.equal(readFileSync(path,'utf8'),'');}));
test('shared directory denies before any usage database creation',()=>fixture((root,key,open)=>{const before=share(root),path=join(root,'usage.db');assert.throws(()=>open(path),denied);assert.ok(!existsSync(path));assert.equal(permissions(root),before);}));
test('shared SQLite sidecars retain exact bytes and permissions after denial',()=>fixture((root,key,open)=>{const path=join(root,'usage.db');writeFileSync(path,'',{mode:0o600});for(const suffix of ['-wal','-shm','-journal']){const side=path+suffix;writeFileSync(side,'unchanged',{mode:0o600});const before=share(side);assert.throws(()=>open(path),denied);assert.equal(permissions(side),before);assert.equal(readFileSync(side,'utf8'),'unchanged');assert.equal(readFileSync(path,'utf8'),'');rmSync(side);}}));
test('symlinked directory denies without following its path',()=>fixture((root,key,open)=>{const real=join(root,'real'),linked=join(root,'linked');mkdirSync(real,{mode:0o700});symlinkSync(real,linked);assert.throws(()=>open(join(linked,'usage.db')),denied);assert.ok(!existsSync(join(real,'usage.db')));}));
test('wrong-key constructor failure releases file leases and permits correct-key reopen',()=>fixture((root,key,open)=>{const path=join(root,'usage.db'),backup=join(root,'retained.db');open(path).close();const wrong=randomBytes(32);try{assert.throws(()=>new InferenceUsageStore({path,storageKey:wrong}),/INFERENCE_STORAGE_KEY_MISMATCH/);}finally{wrong.fill(0);}renameSync(path,backup);renameSync(backup,path);open(path).close();}));
test('Windows directory lease prevents path replacement; POSIX verifies private owner and mode',()=>fixture((root,key,open)=>{const path=join(root,'usage.db'),replacement=root+'-moved',store=open(path);try{if(process.platform==='win32')assert.throws(()=>renameSync(root,replacement),e=>['EPERM','EACCES','EBUSY'].includes(e.code));else{assert.equal(statSync(root).uid,process.getuid());assert.equal(statSync(root).mode&0o077,0);}}finally{store.close();}}));
