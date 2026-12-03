// I_Mortal trusted operator fixture ONLY. Never ship or expose as an app tool.
import {realpathSync} from 'node:fs';
import {resolve,dirname,basename,join} from 'node:path';
import {tmpdir} from 'node:os';
import {TradingStore} from '../../src/storage.mjs';
let wire='',failed=false;
const deny=()=>{failed=true;process.exitCode=1;};
process.stdin.setEncoding('utf8');
process.stdin.on('data',chunk=>{if(Buffer.byteLength(wire)+Buffer.byteLength(chunk)>1024){deny();process.stdin.destroy();return;}wire+=chunk;});
process.stdin.on('error',deny);
process.stdin.on('end',()=>{
 let store;
 try{
  if(failed||process.argv.length!==2)throw Error();
  const value=JSON.parse(wire);
  if(!value||Array.isArray(value)||Object.keys(value).sort().join(',')!=='directory,ref'||typeof value.directory!=='string'||value.directory.length>512||typeof value.ref!=='string'||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value.ref))throw Error();
  const directory=resolve(value.directory),root=realpathSync(tmpdir());
  if(directory!==value.directory||realpathSync(directory)!==directory||dirname(directory)!==root||!/^imortal-public-credential-worker-[A-Za-z0-9_-]+$/.test(basename(directory)))throw Error();
  store=new TradingStore(join(directory,'public-fixture.db'));
  store.revokeBinding('public-account',value.ref);
  store.close();store=null;
  process.stdout.write('I_Mortal_PUBLIC_REVOCATION_COMMITTED\n');
 }catch{deny();}
 finally{if(store)try{store.close();}catch{deny();}}
});
