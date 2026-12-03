import { parseChallenge, snapshotChallenge, serializeChallenge, drawChallenge } from './qr-challenge.mjs';
import { automaticQrVerification } from './automatic-qr-verification.mjs';

const $ = id => document.getElementById(id);
const dialog = $('qr-dialog');
const video = $('qr-video');
const frame = document.createElement('canvas');
let stream = null, cameraEpoch = 0, timer = null, candidate = null, issued = null;
let mode = 'display', available = false, csrf = null, requestEpoch = 0;

function status(text, error = false) {
  $('qr-status').textContent = text;
  $('qr-status').className = `notice ${error ? 'error' : 'info'}`;
}
function stopCamera() {
  cameraEpoch++;
  clearTimeout(timer);
  stream?.getTracks().forEach(track => track.stop());
  stream = null;
  video.srcObject = null;
  frame.width = frame.height = 1;
  video.hidden = true;
  $('qr-start-camera').disabled = false;
  $('qr-stop-camera').disabled = true;
}
function switchMode(value) {
  automaticVerification.reset();
  candidate=null; $('qr-review').disabled=true;
  $('qr-request-details').hidden=true;
  for(const id of ['qr-device-id','qr-key-digest','qr-request-expiry'])$(id).textContent='';
  stopCamera();
  mode = value;
  $('qr-display-panel').hidden = value !== 'display';
  $('qr-scan-panel').hidden = value !== 'scan';
  $('qr-display-tab').setAttribute('aria-pressed', String(value === 'display'));
  $('qr-scan-tab').setAttribute('aria-pressed', String(value === 'scan'));
}
async function transport(path, options, signal) {
  const controller = new AbortController();
  const abort = () => controller.abort();
  if (signal?.aborted) abort();
  signal?.addEventListener('abort', abort, {once:true});
  const timeout = setTimeout(abort, 15000);
  try {
    const response=await fetch(path, {...options, cache:'no-store', credentials:'same-origin', redirect:'error', signal:controller.signal});
    let data=null;
    if(response.ok){try{data=await response.json();}catch{throw new Error('Device service returned an unreadable response.');}}
    return {ok:response.ok,status:response.status,data};
  }
  finally { clearTimeout(timeout); signal?.removeEventListener('abort', abort); }
}
async function api(path, body, signal) {
  if (body !== undefined && !csrf) {
    const response = await transport('/auth/web/csrf', {}, signal);
    if (!response.ok) throw new Error('Security check unavailable.');
    const token=response.data?.token;
    if(typeof token!=='string'||!token||token.length>8192)throw new Error('Security check unavailable.');
    csrf=token;
  }
  if(signal?.aborted)throw new DOMException('Request cancelled','AbortError');
  // CSRF retrieval may outlive the QR. Recheck before sending its public fields.
  if(path==='/auth/web/devices/qr/inspect')body=snapshotChallenge(body);
  const response = await transport(path, {method:body===undefined?'GET':'POST',
    headers:body===undefined?{}:{'Content-Type':'application/json','X-CSRF-Token':csrf},
    body:body===undefined?undefined:path==='/auth/web/devices/qr/inspect'?serializeChallenge(body):JSON.stringify(body)}, signal);
  if(response.status===403)csrf=null;
  if(response.status===429)throw new Error('Too many requests. Wait before trying again.');
  if(response.status===503)throw new Error('Secure device enrollment is not connected.');
  if(!response.ok)throw new Error('The server could not verify this request.');
  return response.data;
}
const automaticVerification=automaticQrVerification({
  inspect:(data,signal)=>api('/auth/web/devices/qr/inspect',data,signal),
  isActive:()=>dialog.open&&mode==='scan',
  onState:(state,message)=>{
    $('qr-review').disabled=state!=='failed'||!candidate;
    status(message,['invalid','expired','failed'].includes(state));
  }
});
function readCandidate(text) {
  candidate = null;
  $('qr-review').disabled = true;
  $('qr-request-details').hidden = true;
  for (const id of ['qr-device-id', 'qr-key-digest', 'qr-request-expiry']) $(id).textContent = '';
  try {
    candidate = parseChallenge(text);
    $('qr-device-id').textContent = candidate.requestingDeviceId;
    $('qr-key-digest').textContent = candidate.requestingDevicePublicKeyDigest;
    $('qr-request-expiry').textContent = new Date(candidate.expiresAtUtc).toLocaleString();
    $('qr-request-details').hidden = false;
    stopCamera();
    void automaticVerification.verify(candidate);
  } catch { automaticVerification.reset(); status('This is not a valid current device-linking request. Scan a fresh I-Mortal QR code.', true); }
}

for (const button of document.querySelectorAll('.qr-open')) button.addEventListener('click', async () => {
  const epoch = ++requestEpoch;
  dialog.showModal();
  status('Checking device enrollment…');
  try {
    const result = await api('/auth/web/devices/qr/status');
    if (epoch !== requestEpoch || !dialog.open) return;
    available = result.available === true;
    $('qr-generate').disabled = !available;
    status(available ? 'Create a request on the new device, then review it on an already enrolled device.' :
      'Secure QR enrollment is not connected yet. You can scan a request locally, but cannot issue or approve a device request.');
  } catch {
    if (epoch === requestEpoch && dialog.open) status('Device enrollment status is unavailable. Camera and image reading remain local.', true);
  }
});
$('qr-close').addEventListener('click', () => dialog.close());
dialog.addEventListener('close', () => {
  automaticVerification.reset();
  requestEpoch++;
  stopCamera();
  candidate = issued = null;
  $('qr-payload').value = '';
  $('qr-image').value = '';
  for (const id of ['qr-device-id', 'qr-key-digest', 'qr-request-expiry']) $(id).textContent = '';
  $('qr-request-details').hidden = true;
  $('qr-review').disabled = true;
  $('device-qr').hidden = true;
  $('qr-empty').hidden = false;
  $('qr-expiry').hidden = true;
});
$('qr-display-tab').addEventListener('click', () => switchMode('display'));
$('qr-scan-tab').addEventListener('click', () => switchMode('scan'));
$('qr-stop-camera').addEventListener('click', () => { stopCamera(); status('Camera stopped.'); });
$('qr-start-camera').addEventListener('click', async () => {
  stopCamera();
  const epoch = cameraEpoch;
  if (!window.jsQR || !navigator.mediaDevices?.getUserMedia) {
    status('Camera scanning is unavailable here. Select a QR image or paste the request instead.', true); return;
  }
  $('qr-start-camera').disabled = true;
  $('qr-stop-camera').disabled = false;
  status('Waiting for camera permission…');
  try {
    const next = await navigator.mediaDevices.getUserMedia({ audio: false, video: { facingMode: { ideal: 'environment' } } });
    if (epoch !== cameraEpoch || !dialog.open || mode !== 'scan' || document.hidden) {
      next.getTracks().forEach(track => track.stop()); return;
    }
    stream = next;
    video.srcObject = stream;
    video.hidden = false;
    $('qr-stop-camera').disabled = false;
    await video.play();
    status('Camera active. Point it at the I-Mortal device request. Images stay on this device.');
    function scan() {
      if (!stream || epoch !== cameraEpoch) return;
      try {
      if (video.readyState >= 2 && video.videoWidth > 0) {
        const scale = Math.min(1, 960 / Math.max(video.videoWidth, video.videoHeight));
        frame.width = Math.round(video.videoWidth * scale); frame.height = Math.round(video.videoHeight * scale);
        const context = frame.getContext('2d', { willReadFrequently: true });
        context.drawImage(video, 0, 0, frame.width, frame.height);
        const pixels = context.getImageData(0, 0, frame.width, frame.height);
        const qr = window.jsQR(pixels.data, pixels.width, pixels.height);
        if (qr) readCandidate(qr.data);
      }
      } catch {
        stopCamera(); status('Camera decoding failed. Select a QR image or paste the request instead.', true); return;
      }
      if (stream) timer = setTimeout(scan, 180);
    }
    scan();
  } catch {
    if (epoch === cameraEpoch) { stopCamera(); status('Camera access failed or was denied. Select a QR image or paste the request instead.', true); }
  }
});
$('qr-image').addEventListener('change', async () => {
  stopCamera();
  const epoch = requestEpoch, file = $('qr-image').files[0];
  if (!file) return;
  let bitmap;
  try {
    if (!['image/png', 'image/jpeg', 'image/webp'].includes(file.type) || file.size > 5 * 1024 * 1024)
      throw new Error('Select a PNG, JPEG or WebP image under 5 MB.');
    if (!window.jsQR) throw new Error('Image scanning is unavailable. Paste the request instead.');
    bitmap = await createImageBitmap(file);
    if (epoch !== requestEpoch || !dialog.open) return;
    const scale = Math.min(1, 1600 / Math.max(bitmap.width, bitmap.height));
    frame.width = Math.max(1, Math.round(bitmap.width * scale)); frame.height = Math.max(1, Math.round(bitmap.height * scale));
    const context = frame.getContext('2d', { willReadFrequently: true });
    context.drawImage(bitmap, 0, 0, frame.width, frame.height);
    const pixels = context.getImageData(0, 0, frame.width, frame.height);
    const qr = window.jsQR(pixels.data, pixels.width, pixels.height);
    if (!qr) throw new Error('No readable QR code found. Try a sharper image.');
    readCandidate(qr.data);
  } catch { if (epoch === requestEpoch && dialog.open) status('The image could not be read. Use a clear PNG, JPEG or WebP image under 5 MB, or paste the public request.', true); }
  finally { bitmap?.close(); $('qr-image').value = ''; }
});
$('qr-read-payload').addEventListener('click', () => readCandidate($('qr-payload').value));
$('qr-generate').addEventListener('click', async () => {
  if (!available) return;
  const epoch = requestEpoch;
  $('qr-generate').disabled = true;
  try {
    const response = await api('/auth/web/devices/qr/challenge', {});
    if (epoch !== requestEpoch || !dialog.open) return;
    issued = snapshotChallenge(response);
    drawChallenge($('device-qr'), issued, window.qrcode);
    $('device-qr').hidden = false; $('qr-empty').hidden = true; $('qr-expiry').hidden = false;
    status('Request issued. Scan it on an already enrolled device. No login has been granted.');
  } catch { if (epoch === requestEpoch && dialog.open) status('The device request could not be confirmed. Check protected enrollment status before trying again. No account access is granted.', true); }
  finally { $('qr-generate').disabled = !available; }
});
$('qr-review').addEventListener('click', () => { if(candidate)void automaticVerification.verify(candidate,{retry:true}); });
setInterval(() => {
  if (issued) {
    const remaining = Math.max(0, Math.ceil((Date.parse(issued.expiresAtUtc) - Date.now()) / 1000));
    $('qr-expiry').textContent = `Expires in ${remaining}s`;
    if (!remaining) {
      issued = null; $('device-qr').hidden = true; $('qr-empty').hidden = false;
      status('Request expired. Create a fresh request to continue.');
    }
  }
  if (candidate && Date.parse(candidate.expiresAtUtc) <= Date.now()) {
    automaticVerification.reset();
    candidate = null; $('qr-review').disabled = true;
    status('Scanned request expired. Scan a fresh request.', true);
  }
}, 1000);
document.addEventListener('visibilitychange', () => { if (document.hidden) stopCamera(); });
window.addEventListener('pagehide', () => { automaticVerification.reset(); stopCamera(); if(dialog.open)dialog.close(); });
window.addEventListener('imortal-session-ended', () => { if (dialog.open) dialog.close(); });
