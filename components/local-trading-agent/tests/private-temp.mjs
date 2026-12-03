// Trusted software-test runner seam only. Never ship this fixture as an agent tool.
import {mkdtempSync as make,rmSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const script=fileURLToPath(new URL('./windows-store-fixture.ps1',import.meta.url));
export function windowsFixture(operation,path){
 const result=spawnSync('pwsh.exe',['-NoProfile','-NonInteractive','-File',script,'-Operation',operation,'-Path',path],{encoding:'utf8',shell:false,windowsHide:true,timeout:15000,maxBuffer:65536});
 if(result.error||result.status!==0||! /^[a-f0-9]{64}$/.test(result.stdout.trim()))throw Error('WINDOWS_SYNTHETIC_ACL_FIXTURE_FAILED');
 return result.stdout.trim();
}
export function mkdtempSync(prefix){const path=make(prefix);try{if(process.platform==='win32')windowsFixture('protect-empty-directory',path);return path;}catch(error){rmSync(path,{recursive:true,force:true});throw error;}}
