// Client scheduling only: no device enrollment, signing or wallet authority.
import {snapshotChallenge,serializeChallenge} from './qr-challenge.mjs';
export function automaticQrVerification({inspect,isActive,onState}) {
  let epoch=0,key=null,state='idle',controller=null;
  function reset(){epoch++;controller?.abort();controller=null;key=null;state='idle';}
  async function verify(candidate,{retry=false}={}) {
    if(!isActive())return;
    let data,next;
    try{data=snapshotChallenge(candidate);next=serializeChallenge(data);}
    catch{reset();onState('invalid','Device request is invalid or expired. Scan a fresh request.');return;}
    if(retry&&(key!==next||state!=='failed'))return;
    if(!retry&&key===next)return; // A camera frame must not cause repeated requests.
    controller?.abort();controller=new AbortController();const signal=controller.signal;
    const current=++epoch;key=next;state='pending';
    onState(state,'Automatically requesting protected device verification… No device or wallet access has been granted.');
    const active=()=>current===epoch&&!signal.aborted&&isActive();
    try {
      await inspect(data,signal);
      if(!active())return;
      if(Date.parse(data.expiresAtUtc)<=Date.now()){
        state='expired';onState(state,'Device request expired during verification. Scan a fresh request.');return;
      }
      // HTTP success is neither possession proof nor finalized recovery enrollment.
      state='reviewed';onState(state,'Verification request received. Device approval and protected key-possession checks are still required. Wallet recovery also requires its separately approved, confirmed enrollment.');
    } catch {
      if(!active())return;
      state='failed';onState(state,'Protected verification is unavailable or incomplete. No device has been linked or verified and no wallet access has been granted. You can retry this request before it expires.');
    }
  }
  return Object.freeze({verify,reset});
}
