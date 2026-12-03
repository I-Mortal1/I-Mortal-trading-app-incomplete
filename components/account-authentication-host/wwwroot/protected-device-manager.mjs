// Explicit native-host composition. Import only from the reviewed host entry
// point; neither window globals nor QR payloads can supply protected services.
import {createProtectedDeviceLinking} from './protected-device-linking.mjs';
import {mountDeviceManager} from './device-manager.mjs';

export function mountProtectedDeviceManager({document:doc,native,authority,wallets,clock=Date.now}){
 if(!doc?.defaultView||!doc.body||typeof doc.getElementById!=='function')throw Error('DEVICE_MANAGER_DOCUMENT_REQUIRED');
 // Replacing a live/offline manager must be an explicit teardown, not silently
 // attaching a second transport to a stale dialog or its listeners.
 if(doc.getElementById('device-manager'))throw Error('DEVICE_MANAGER_TEARDOWN_REQUIRED');
 const transport=createProtectedDeviceLinking({native,authority,wallets,clock});
 return mountDeviceManager(doc,transport);
}
