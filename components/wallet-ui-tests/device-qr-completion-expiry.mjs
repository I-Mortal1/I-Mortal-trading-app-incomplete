// Synthetic time/providers only. Countdown callbacks are deliberately withheld.
import assert from 'node:assert/strict';import{JSDOM}from'jsdom';import{readFile}from'node:fs/promises';import{resolve}from'node:path';import{pathToFileURL}from'node:url';
const root=pathToFileURL(resolve(process.argv[2]??'components/account-authentication-host/wwwroot')+'/');
const {mountDeviceManager}=await import(new URL('device-manager.mjs',root));
const wait=()=>new Promise(r=>setTimeout(r,20)),h=n=>String(n).repeat(64),realNow=Date.now;
let cases=0;
try{for(const shared of [false,true])for(const timing of ['before-completion','during-reload','valid']){
 let now=realNow(),completeResolve,loads=0,dispatched=0;
 Date.now=()=>now;
 const request=shared?{protocol:'imortal-shared-custody-proposal-v1',request_ref:h(1),proposer_account_ref:h(2),proposer_device_ref:h(3),wallet_ref:h(4),network:'base',profile:'shared-custody-wallet-v1',withdrawal_threshold:2,recovery_scope:'account-and-wallet',nonce:h(5),created_at:now,expires_at:now+60000}:{protocol:'imortal-host-device-pairing-v1',request_ref:h(1),host_ref:h(2),host_channel_fingerprint:h(3),nonce:h(4),created_at:now,expires_at:now+60000};
 const result=shared?{request_ref:request.request_ref,shared_custody_confirmed:true,withdrawal_threshold:2,account_and_wallet_recovery_enrolled:true}:{request_ref:request.request_ref,host_ref:request.host_ref,account_link_confirmed:true,distinct_hardware_key_verified:true,supported_wallet_permissions_confirmed:true};
 const dom=new JSDOM(shared?'<button data-device-manager>Devices</button>':'<button class="qr-open">Setup</button>',{url:'https://example.test',runScripts:'outside-only'}),w=dom.window;
 w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};w.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new w.Event('close'));};w.HTMLCanvasElement.prototype.getContext=()=>({fillRect(){},set fillStyle(v){}});w.eval(await readFile(new URL('vendor/qrcode.js',root),'utf8'));
 const transport={async listDevices(){loads++;if(timing==='during-reload'&&dispatched)now=request.expires_at;return[];},async enrollDevice(){},async unlinkDevice(){},async createHostPairingRequest(){return request;},async createSharedCustodyRequest(){return request;},completeHostPairing(){dispatched++;return new Promise(r=>completeResolve=r);},completeSharedCustodyHost(){dispatched++;return new Promise(r=>completeResolve=r);}};
 const api=mountDeviceManager(w.document,transport),q=s=>w.document.querySelector(s);
 try{q(shared?'[data-device-manager]':'.qr-open').click();await wait();q('[data-link]').click();q('[data-generate]').click();await wait();assert.equal(dispatched,1);const priorLoads=loads;if(timing==='before-completion')now=request.expires_at;completeResolve(result);await wait();
  if(timing==='valid')assert.match(q('[data-status]').textContent,/confirmed/);else{assert.doesNotMatch(q('[data-status]').textContent,/Shared custody confirmed|This host is linked/);assert.equal(q('[data-generated]').hidden,true);assert.equal(q('canvas').width,0);assert(q('[data-generate]').disabled);if(timing==='before-completion')assert.equal(loads,priorLoads);}
 }finally{api.destroy();w.close();}cases++;
}}finally{Date.now=realNow;}
console.log(`Passed ${cases} host/shared delayed-countdown completion, reload-expiry and valid-completion cases. Synthetic providers/time only.`);
