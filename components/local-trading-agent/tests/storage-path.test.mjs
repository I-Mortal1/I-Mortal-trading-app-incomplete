import {mkdtempSync} from './private-temp.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {rmSync,writeFileSync,symlinkSync,linkSync,chmodSync,statSync,readFileSync,mkdirSync,existsSync} from 'node:fs';
import {windowsFixture} from './private-temp.mjs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {TradingStore} from '../src/storage.mjs';
function fixture(run){const root=mkdtempSync(join(tmpdir(),'imortal-path-'));try{run(root);}finally{rmSync(root,{recursive:true,force:true});}}

test('orphan sidecar links deny before database creation',()=>fixture(root=>{
 const path=join(root,'store.db'),target=join(root,'absent-public-target');
 for(const suffix of ['-wal','-shm','-journal']){
  symlinkSync(target,path+suffix);
  assert.throws(()=>new TradingStore(path),/PRIVATE_STORE_FILE/);
  assert.equal(existsSync(path),false);assert.equal(existsSync(target),false);rmSync(path+suffix);
 }
}));
test('private store creates and reopens without losing records',()=>fixture(root=>{const path=join(root,'store.db');const first=new TradingStore(path);first.close();const reopened=new TradingStore(path);reopened.close();if(process.platform!=='win32')assert.equal(statSync(path).mode&0o077,0);}));
test('symlink database never modifies its target',()=>fixture(root=>{const target=join(root,'target');writeFileSync(target,'unchanged',{mode:0o600});const path=join(root,'store.db');symlinkSync(target,path);assert.throws(()=>new TradingStore(path),/PRIVATE_STORE_FILE/);assert.equal(readFileSync(target,'utf8'),'unchanged');}));
test('hardlinked database is rejected',()=>fixture(root=>{const target=join(root,'target');writeFileSync(target,'unchanged',{mode:0o600});const path=join(root,'store.db');linkSync(target,path);assert.throws(()=>new TradingStore(path),/PRIVATE_STORE_FILE/);assert.equal(readFileSync(target,'utf8'),'unchanged');}));
test('symlink WAL sidecar is rejected before database open',()=>fixture(root=>{const path=join(root,'store.db');const target=join(root,'target');writeFileSync(target,'unchanged',{mode:0o600});symlinkSync(target,path+'-wal');assert.throws(()=>new TradingStore(path),/PRIVATE_STORE_FILE/);assert.equal(readFileSync(target,'utf8'),'unchanged');}));
function share(path){if(process.platform==='win32')return windowsFixture('share-read',path);chmodSync(path,statSync(path).isDirectory()?0o755:0o644);return statSync(path).mode&0o777;}
function permissions(path){return process.platform==='win32'?windowsFixture('snapshot',path):statSync(path).mode&0o777;}
test('shared file permissions are rejected without silently changing them',()=>fixture(root=>{const path=join(root,'store.db');writeFileSync(path,'');const expected=share(path);assert.throws(()=>new TradingStore(path),/PRIVATE_STORE_FILE/);assert.equal(permissions(path),expected);assert.equal(readFileSync(path,'utf8'),'');}));

test('shared directory is rejected before any database is created',()=>fixture(root=>{const expected=share(root);const path=join(root,'store.db');assert.throws(()=>new TradingStore(path),/PRIVATE_STORE_DIRECTORY/);assert.equal(existsSync(path),false);assert.equal(permissions(root),expected);}));

test('shared SQLite sidecars are rejected without changing content or permissions',()=>fixture(root=>{const path=join(root,'store.db');writeFileSync(path,'',{mode:0o600});for(const suffix of ['-wal','-shm','-journal']){const sidecar=path+suffix;writeFileSync(sidecar,'unchanged',{mode:0o600});const expected=share(sidecar);assert.throws(()=>new TradingStore(path),/PRIVATE_STORE_FILE/);assert.equal(readFileSync(path,'utf8'),'');assert.equal(readFileSync(sidecar,'utf8'),'unchanged');assert.equal(permissions(sidecar),expected);rmSync(sidecar);}}));
test('symlink directory is rejected',()=>fixture(root=>{const real=join(root,'real');mkdirSync(real,{mode:0o700});const linked=join(root,'linked');symlinkSync(real,linked);assert.throws(()=>new TradingStore(join(linked,'store.db')),/PRIVATE_STORE_DIRECTORY/);}));
