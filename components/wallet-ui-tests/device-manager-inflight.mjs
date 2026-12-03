// Synthetic pending transports; abort does not imply remote rollback.
import assert from 'node:assert/strict';import{JSDOM}from'jsdom';import{pathToFileURL}from'node:url';import{resolve}from'node:path';
const root=pathToFileURL(resolve(process.argv[2]??'components/account-authentication-host/wwwroot')+'/');
const {mountDeviceManager}=await import(new URL('device-manager.mjs',root));
const wait=()=>new Promise(r=>setTimeout(r,20)),ref='a'.repeat(64);
let cases=0;
for(const outcome of ['resolve','reject'])for(const navigation of ['close','back','timeout','session']){
 let settle,calls=0,loads=0;
 const transport={async listDevices(){loads++;return[{device_ref:ref,label:'Linked',platform:'Android',can_unlink:true}];},async enrollDevice(){},unlinkDevice(){calls++;return new Promise((ok,no)=>settle=()=>outcome==='resolve'?ok({device_ref:ref,all_authority_revoked:true,revocation_tombstone_retained:true}):no(Error('SYNTHETIC_STOP')));}};
 const dom=new JSDOM('<button data-device-manager>Devices</button>',{url:'https://example.test'}),w=dom.window;
 w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};w.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new w.Event('close'));};
 const api=mountDeviceManager(w.document,transport),q=s=>w.document.querySelector(s),open=()=>q('[data-device-manager]').click();
 open();await wait();let deadline;const schedule=globalThis.setTimeout;
 if(navigation==='timeout')globalThis.setTimeout=(fn,ms,...args)=>ms===30000?(deadline=fn,schedule(()=>{},1)):schedule(fn,ms,...args);
 try{q('[data-unlink]').click();}finally{globalThis.setTimeout=schedule;}assert.equal(calls,1);
 if(navigation==='close'){q('[data-close]').click();open();}else if(navigation==='back')q('[data-back]').click();else if(navigation==='timeout')deadline();else{w.dispatchEvent(new w.Event('imortal-session-ended'));open();}
 const before=loads;assert(q('[data-link]').disabled);q('[data-link]').click();q('[data-unlink]')?.click();assert.equal(calls,1);assert.equal(loads,before);
 settle();await wait();assert(!q('[data-status]').textContent.includes('authority has been revoked'));assert(q('[data-link]').disabled);
 q('[data-close]').click();open();await wait();assert.equal(loads,before+1);assert.equal(q('[data-link]').disabled,false);assert.equal(calls,1);
 api.destroy();w.close();cases++;
}
console.log(`Passed ${cases} unresolved-removal navigation/settlement cases; late success is discarded, duplicate requests blocked and fresh list reload required. Synthetic providers only.`);
