import {recipientFromQr} from './send-qr.mjs';
const $=id=>document.getElementById(id),dialog=$('transaction-dialog'),video=$('send-camera'),status=$('send-camera-status'),canvas=document.createElement('canvas');
let stream=null,epoch=0,timer=null;
function stop(){epoch++;clearTimeout(timer);stream?.getTracks().forEach(track=>track.stop());stream=null;video.srcObject=null;video.hidden=true;$('send-camera-stop').hidden=true;$('send-scan-recipient').disabled=false;}
async function apply(raw){
 try{if($('transaction-title').textContent!=='Send'||!dialog.open)throw Error('Open Send before scanning a recipient.');const current=epoch,network=$('transaction-network').value,address=await recipientFromQr(raw,network);if(current!==epoch||!dialog.open||$('transaction-network').value!==network)return;stop();$('transaction-destination').value=address;$('transaction-destination').dispatchEvent(new Event('input',{bubbles:true}));status.textContent='Recipient filled. Verify the address and network before approving any transfer. No funds have been sent.';}
 catch(error){status.textContent=error.message;}
}
$('send-scan-recipient').addEventListener('click',async()=>{
 stop();const current=epoch;status.textContent='Requesting camera access…';
 try{
  if(!window.isSecureContext||!navigator.mediaDevices?.getUserMedia)throw Error('Camera requires HTTPS and camera permission.');
  if(typeof window.jsQR!=='function')throw Error('QR decoder unavailable. Refresh the page and retry.');
  $('send-scan-recipient').disabled=true;
  const obtained=await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:'environment'}},audio:false});
  if(current!==epoch||!dialog.open){obtained.getTracks().forEach(track=>track.stop());return;}
  stream=obtained;video.srcObject=stream;video.hidden=false;$('send-camera-stop').hidden=false;await video.play();
  if(current!==epoch||!dialog.open)return;status.textContent='Point the camera at the receiving wallet’s address QR.';
  const scan=()=>{if(current!==epoch||!dialog.open)return;try{
   if(video.readyState>=2&&video.videoWidth){const scale=Math.min(1,1280/Math.max(video.videoWidth,video.videoHeight));canvas.width=Math.round(video.videoWidth*scale);canvas.height=Math.round(video.videoHeight*scale);const context=canvas.getContext('2d',{willReadFrequently:true});context.drawImage(video,0,0,canvas.width,canvas.height);const frame=context.getImageData(0,0,canvas.width,canvas.height),code=window.jsQR(frame.data,frame.width,frame.height);if(code?.data){stop();apply(code.data);return;}}
   timer=setTimeout(scan,250);
  }catch{stop();status.textContent='Unable to decode the camera image. Restart scanning and try again.';}};scan();
 }catch(error){if(current===epoch){stop();status.textContent=error.name==='NotAllowedError'?'Camera permission blocked. Allow Camera in browser site settings.':error.name==='NotFoundError'?'No camera was found.':error.name==='NotReadableError'?'Camera is in use or blocked by device settings.':error.message;}}
});
$('send-camera-stop').addEventListener('click',stop);
dialog.addEventListener('close',stop);window.addEventListener('pagehide',stop);document.addEventListener('visibilitychange',()=>{if(document.hidden)stop();});
window.addEventListener('imortal-transaction-open',()=>{stop();status.textContent='';});$('transaction-network').addEventListener('change',()=>{stop();status.textContent='';});

window.addEventListener('imortal-token-picker-open',stop);window.addEventListener('imortal-token-picked',()=>{stop();status.textContent='';});
