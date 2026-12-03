import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {JSDOM} from 'jsdom';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const root=pathToFileURL(resolve(process.argv[2]??'components/account-authentication-host/wwwroot')+'/');
const html=await readFile(new URL('index.html',root),'utf8');
const settle=()=>new Promise(r=>setTimeout(r,0));
let count=0;
for(const path of ['generate','image'])for(const type of ['message','accessor','string']){
 const dom=new JSDOM(html,{url:'https://wallet.invalid/',runScripts:'outside-only'}),w=dom.window;
 const names=['window','document','fetch','setInterval','createImageBitmap'],saved=new Map(names.map(k=>[k,globalThis[k]]));let reads=0;
 const failure=type==='string'?'SYNTHETIC_SECRET_SENTINEL':type==='message'?Error('SYNTHETIC_SECRET_SENTINEL'):Object.defineProperty({},'message',{get(){reads++;throw Error('SYNTHETIC_SECRET_SENTINEL');}});
 w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};w.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new w.Event('close'));};
 w.fetch=async url=>{if(url.endsWith('/challenge'))throw failure;return{ok:true,status:200,json:async()=>url.endsWith('/csrf')?{token:'synthetic-csrf'}:{available:true}};};w.jsQR=()=>null;
 try{
 globalThis.window=w;globalThis.document=w.document;globalThis.fetch=w.fetch;globalThis.setInterval=()=>0;globalThis.createImageBitmap=async()=>{throw failure;};
 await import(new URL('qr-enrollment.js?redaction='+path+type,root));
 w.document.querySelector('.qr-open').click();await settle();await settle();
 if(path==='generate')w.document.getElementById('qr-generate').click();
 else{const input=w.document.getElementById('qr-image');Object.defineProperty(input,'files',{value:[{type:'image/png',size:10}]});input.dispatchEvent(new w.Event('change'));}
 await settle();await settle();
 const status=w.document.getElementById('qr-status').textContent;
 assert(!status.includes('SENTINEL'));assert.equal(reads,0);assert.match(status,path==='generate'?/could not be confirmed/:/image could not be read/i);count++;
 }finally{for(const [k,v]of saved){if(v===undefined)delete globalThis[k];else globalThis[k]=v;}w.close();}
}
console.log(`Passed ${count} synthetic secret-bearing QR error redaction cases.`);
