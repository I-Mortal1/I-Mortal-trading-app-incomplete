// Synthetic UI boundary tests. No hardware verification or remote mutation.
import assert from 'node:assert/strict';
import {JSDOM} from 'jsdom';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const root=pathToFileURL(resolve(process.argv[2]??'components/account-authentication-host/wwwroot')+'/');
const {mountDeviceManager}=await import(new URL('device-manager.mjs',root));
const wait=()=>new Promise(r=>setTimeout(r,20)),ref='a'.repeat(64),relationship='b'.repeat(64);
let cases=0;
for(const shared of [false,true])for(const variant of ['valid','getter','extra','proxy-get','reset-during-snapshot']){
 const dom=new JSDOM('<button data-device-manager>Devices</button>',{url:'https://example.test'}),w=dom.window;
 w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};
 w.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new w.Event('close'));};
 let loads=0,reads=0;
 const reply=shared?{relationship_ref:relationship,device_ref:ref,all_shared_authority_revoked:true,contract_finality_verified:true,withdrawal_policy_preserved:true}:{device_ref:ref,all_authority_revoked:true,revocation_tombstone_retained:true};
 let result=reply;
 if(variant==='getter')Object.defineProperty(reply,'device_ref',{enumerable:true,get(){reads++;return ref;}});
 if(variant==='extra')Object.defineProperty(reply,'private_payload',{value:'synthetic-disallowed-field'});
 if(variant==='proxy-get')result=new Proxy(reply,{get(target,key){if(key==='then')return undefined;reads++;throw Error('SYNTHETIC_PROVIDER_DETAIL');}});
 if(variant==='reset-during-snapshot')result=new Proxy(reply,{ownKeys(target){w.dispatchEvent(new w.Event('imortal-session-ended'));return Reflect.ownKeys(target);}});
 const transport={async listDevices(){loads++;return shared?[]:[{device_ref:ref,label:'Linked',platform:'Android',can_unlink:true}];},async enrollDevice(){},async unlinkDevice(){return result;},async listSharedDevices(){return shared?[{relationship_ref:relationship,device_ref:ref,label:'Shared',platform:'Android',can_unshare:true}]:[];},async unshareDevice(){return result;}};
 const api=mountDeviceManager(w.document,transport),q=s=>w.document.querySelector(s);
 try{
 q('[data-device-manager]').click();await wait();assert(q(shared?'[data-unshare]':'[data-unlink]'));
 q(shared?'[data-unshare]':'[data-unlink]').click();await wait();
 const accepted=['valid','proxy-get'].includes(variant);
 assert.equal(loads,accepted?2:1,`${shared}/${variant}: no list refresh after invalid or stale reply`);
 assert.equal(reads,0,'Provider field getters must not run');
 assert.equal(q('[data-status]').textContent.includes('authority revoked')||q('[data-status]').textContent.includes('authority has been revoked'),accepted);
 assert(!q('[data-status]').textContent.includes('SYNTHETIC_PROVIDER_DETAIL'));
 cases++;
 }finally{api.destroy();w.close();}
}
console.log(`Passed ${cases} device-management reply snapshot cases.`);
