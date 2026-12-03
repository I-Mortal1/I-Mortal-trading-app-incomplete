import assert from 'node:assert/strict';
import {JSDOM} from 'jsdom';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url);
const {mountProtectedDeviceManager}=await import(new URL('protected-device-manager.mjs',root));
const {mountDeviceManager}=await import(new URL('device-manager.mjs',root));
const settle=()=>new Promise(r=>setTimeout(r,10));
const dom=new JSDOM('<button data-device-manager>Devices</button>',{url:'https://example.test'}),w=dom.window,doc=w.document;
let detachedOpens=0,reads=0,late,blocked=false,signal;
w.HTMLDialogElement.prototype.showModal=function(){if(!this.isConnected)detachedOpens++;this.open=true;};
w.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new w.Event('close'));};
const deny=async()=>{throw Error('NOT_ENROLLED');};
const ports={document:doc,native:{approve:deny,prepareDeviceRequest:deny},authority:{
 async authenticate(){return {account_ref:'a'.repeat(64),device_ref:'b'.repeat(64),key_fingerprint:'c'.repeat(64),authorization_epoch:1};},
 async listDevices(_s,options){reads++;if(blocked){signal=options.signal;return new Promise(r=>late=r);}return [];},
 verifyDeviceRequest:deny,linkDevice:deny,revokeDevice:deny},wallets:{enrollRecoveryDevice:deny,revokeDeviceAuthority:deny}};
assert.throws(()=>mountProtectedDeviceManager({...ports,native:{}}),/PROTECTED_DEVICE_COMPOSITION_REQUIRED/);
assert.equal(doc.getElementById('device-manager'),null);
// An existing offline manager cannot accidentally be treated as protected.
const offline=mountDeviceManager(doc);
assert.throws(()=>mountProtectedDeviceManager(ports),/TEARDOWN_REQUIRED/);
offline.destroy();
let api=mountProtectedDeviceManager(ports);
assert.deepEqual(Object.keys(api).sort(),['close','destroy']);assert.ok(Object.isFrozen(api));
doc.querySelector('button').click();await settle();assert.equal(reads,1);assert.equal(detachedOpens,0);
api.destroy();api.destroy();api.close();assert.equal(doc.getElementById('device-manager'),null);
// Remounting must not retain the old capture-phase click listener.
api=mountProtectedDeviceManager(ports);doc.querySelector('button').click();await settle();assert.equal(reads,2);assert.equal(detachedOpens,0);
api.close();blocked=true;doc.querySelector('button').click();await settle();assert.ok(late);api.destroy();assert.equal(signal.aborted,true);
late([{device_ref:'d'.repeat(64),label:'Late private response',platform:'Android',can_unlink:true}]);await settle();
assert.equal(doc.getElementById('device-manager'),null);assert.ok(!doc.body.textContent.includes('Late private response'));
blocked=false;api=mountProtectedDeviceManager(ports);doc.querySelector('button').click();await settle();
w.dispatchEvent(new w.Event('imortal-session-ended'));assert.equal(doc.querySelector('dialog').open,false);
api.destroy();doc.querySelector('button').click();await settle();assert.equal(detachedOpens,0);
// These lifecycle events must no longer invoke any destroyed dialog.
w.dispatchEvent(new w.Event('pagehide'));doc.dispatchEvent(new w.Event('visibilitychange'));w.dispatchEvent(new w.Event('imortal-session-ended'));
assert.equal(doc.getElementById('device-manager'),null);w.close();
console.log('Protected composition: explicit ports, fail-closed missing services, no silent upgrade, listener teardown, repeated remount, cancellation, late-result suppression and session-ended cleanup passed. Synthetic services; no hardware acceptance.');
