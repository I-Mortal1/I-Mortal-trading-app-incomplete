import {paymentNetworks,parsePayment,createPayment,drawPayment} from './payment-code.mjs?v=account-qr-20261014';
import {walletRequest,previewMode} from './wallet-api.mjs';
const $=id=>document.getElementById(id),dialog=$('payment-dialog'),video=$('payment-camera'),canvas=document.createElement('canvas');
let walletRequestController=null,stream=null,epoch=0,timer=null,expiryTimer=null;
const status=message=>{$('payment-status').textContent=message;};
function stop(){
 epoch++;clearTimeout(timer);
 const request=walletRequestController;walletRequestController=null;request?.abort();
 stream?.getTracks().forEach(track=>track.stop());stream=null;video.srcObject=null;video.hidden=true;$('payment-camera-start').disabled=false;$('payment-camera-stop').hidden=true;
}
function clearRequest(){
 clearTimeout(expiryTimer);
 const qr=$('payment-qr');qr.hidden=true;qr.width=0;qr.height=0;
 $('payment-review').hidden=true;
 for(const field of ['payment-recipient','payment-value','payment-chain'])$(field).textContent='';
}
function expireRequest(current,message,expiresAt){
 expiryTimer=setTimeout(()=>{if(current!==epoch||!dialog.open)return;clearRequest();status(message);},expiresAt-Date.now());
}
$('open-payments').addEventListener('click',()=>{stop();clearRequest();status('Create a receive request or scan an I-Mortal payment QR.');dialog.showModal();});
$('payment-generate').addEventListener('click',async()=>{
 stop();clearRequest();const current=epoch;
 const controller=new AbortController();walletRequestController=controller;
 status('Checking receiving wallet…');
 try{
  const wallet=previewMode?null:await walletRequest('/auth/web/wallet',{}, {signal:controller.signal});
  if(current!==epoch||!dialog.open)return;
  const network=wallet?.network;
  // Never use an entered or preview address as an authenticated receiving address.
  if(!wallet?.deviceEnrollmentVerified||wallet.canTransact!==true||!Object.hasOwn(paymentNetworks,network??'')||!wallet.address)throw Error('A device-verified wallet address on this network must be provisioned before creating a payment QR.');
  const request=createPayment(network,wallet.address,'');drawPayment($('payment-qr'),request,window.qrcode);$('payment-qr').hidden=false;status('Your account · '+paymentNetworks[network].name+' · '+request.recipient+'. The payer chooses the amount and approves on their device. Expires in 10 minutes.');
  expireRequest(current,'Payment request expired. Create a new QR.',request.expiresAt);
 }catch(error){if(current===epoch&&dialog.open)status(error.message);}
 finally{if(walletRequestController===controller)walletRequestController=null;}
});
function inspect(raw){stop();clearRequest();try{const request=parsePayment(raw);$('payment-recipient').textContent=request.recipient;$('payment-value').textContent=request.amount?request.amount+' '+paymentNetworks[request.network].asset:'Choose amount on your device';$('payment-chain').textContent=paymentNetworks[request.network].name;$('payment-review').hidden=false;status('Review this payment request. A QR does not verify the recipient’s identity. Sending requires the device signer, balance checks and a network fee estimate; these services are not configured.');expireRequest(epoch,'Payment request expired. Scan a fresh QR.',request.expiresAt);}catch(error){status(error.message);}}
function decode(source,width,height){if(!width||!height||typeof window.jsQR!=='function')throw Error('QR decoder unavailable.');const scale=Math.min(1,1280/Math.max(width,height));canvas.width=Math.round(width*scale);canvas.height=Math.round(height*scale);const context=canvas.getContext('2d',{willReadFrequently:true});context.drawImage(source,0,0,canvas.width,canvas.height);const pixels=context.getImageData(0,0,canvas.width,canvas.height);return window.jsQR(pixels.data,pixels.width,pixels.height)?.data;}
$('payment-camera-start').addEventListener('click',async()=>{stop();clearRequest();const current=epoch;try{if(!window.isSecureContext||!navigator.mediaDevices?.getUserMedia)throw Error('Camera requires HTTPS and camera permission.');$('payment-camera-start').disabled=true;const obtained=await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:'environment'}},audio:false});if(current!==epoch||!dialog.open){obtained.getTracks().forEach(track=>track.stop());return;}stream=obtained;video.srcObject=stream;video.hidden=false;$('payment-camera-stop').hidden=false;await video.play();if(current!==epoch||!dialog.open)return;status('Point the camera at an I-Mortal payment QR.');const scan=()=>{if(current!==epoch||!dialog.open)return;try{if(video.readyState>=2){const value=decode(video,video.videoWidth,video.videoHeight);if(value){inspect(value);return;}}timer=setTimeout(scan,250);}catch(error){stop();status(error.message);}};scan();}catch(error){if(current===epoch){stop();status(error.name==='NotAllowedError'?'Camera permission was blocked. Allow Camera in browser site settings.':error.message);}}});
$('payment-camera-stop').addEventListener('click',stop);
window.addEventListener('imortal-payment-scan',event=>{if(!dialog.open)dialog.showModal();inspect(event.detail);});
dialog.addEventListener('close',()=>{stop();clearRequest();status('');});
for(const event of ['imortal-account-loaded','imortal-account-access-lost','imortal-session-ended','pagehide'])
 window.addEventListener(event,()=>{stop();clearRequest();status('Account context changed. Create or scan a fresh payment request.');});
document.addEventListener('visibilitychange',()=>{if(document.hidden){stop();clearRequest();status('');}});
