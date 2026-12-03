// Synthetic camera, providers and wall clock; no native approval or real keys.
import assert from 'node:assert/strict';import{JSDOM}from'jsdom';import{resolve}from'node:path';import{pathToFileURL}from'node:url';
const root=pathToFileURL(resolve(process.argv[2]??'components/account-authentication-host/wwwroot')+'/');
const {mountDeviceManager}=await import(new URL('device-manager.mjs',root));
const wait=()=>new Promise(r=>setTimeout(r,20)),h=n=>String(n).repeat(64),realNow=Date.now;let cases=0;
try{for(const shared of [false,true])for(const timing of ['before-completion','during-reload','valid']){
 let now=realNow(),finish,dispatches=0,loads=0,stopped=0;Date.now=()=>now;
 const qr=shared?{protocol:'imortal-shared-custody-proposal-v1',request_ref:h(1),proposer_account_ref:h(2),proposer_device_ref:h(3),wallet_ref:h(4),network:'base',profile:'shared-custody-wallet-v1',withdrawal_threshold:2,recovery_scope:'account-and-wallet',nonce:h(5),created_at:now,expires_at:now+60000}:{protocol:'imortal-host-device-pairing-v1',request_ref:h(1),host_ref:h(2),host_channel_fingerprint:h(3),nonce:h(4),created_at:now,expires_at:now+60000};
 const result=shared?{request_ref:qr.request_ref,shared_custody_confirmed:true,withdrawal_threshold:2,account_and_wallet_recovery_enrolled:true}:{request_ref:qr.request_ref,host_ref:qr.host_ref,account_link_confirmed:true,distinct_hardware_key_verified:true,supported_wallet_permissions_confirmed:true};
 const dom=new JSDOM('<button data-device-manager>Devices</button>',{url:'https://example.test'}),w=dom.window;
 w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};w.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new w.Event('close'));};w.HTMLMediaElement.prototype.play=async()=>{};Object.defineProperty(w.HTMLVideoElement.prototype,'videoWidth',{get:()=>640});Object.defineProperty(w.HTMLVideoElement.prototype,'videoHeight',{get:()=>480});w.HTMLCanvasElement.prototype.getContext=()=>({drawImage(){},getImageData(){return{data:new Uint8ClampedArray(4)};}});w.jsQR=()=>({data:JSON.stringify(qr)});Object.defineProperty(w.navigator,'mediaDevices',{value:{async getUserMedia(){return{getTracks:()=>[{stop(){stopped++;}}]};}}});
 const approve=()=>{dispatches++;return new Promise(r=>finish=r);};
 const transport={async listDevices(){loads++;if(timing==='during-reload'&&dispatches)now=qr.expires_at;return[];},async enrollDevice(){},async unlinkDevice(){},approveHostPairingRequest:approve,joinSharedCustodyRequest:approve};
 const api=mountDeviceManager(w.document,transport),q=s=>w.document.querySelector(s);
 try{q('[data-device-manager]').click();await wait();q('[data-link]').click();q(shared?'[data-shared-scan]':'[data-scan]').click();await wait();assert.equal(dispatches,1);assert.equal(stopped,1);const priorLoads=loads;if(timing==='before-completion')now=qr.expires_at;finish(result);await wait();
  if(timing==='valid')assert.match(q('[data-status]').textContent,/confirmed/);else{assert.doesNotMatch(q('[data-status]').textContent,/Shared custody confirmed|New device linked/);assert.match(q('[data-status]').textContent,/could not be confirmed/);assert(q('[data-link]').disabled);if(timing==='before-completion')assert.equal(loads,priorLoads);}
 }finally{api.destroy();w.close();}cases++;
}}finally{Date.now=realNow;}
console.log(`Passed ${cases} scanned host/shared expiry-before-completion, reload-expiry and valid-approval cases. Synthetic providers only.`);
