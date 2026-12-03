// Public invitation format. Shape validation grants no account authority.
const fields=['protocol','invitation_ref','account_ref','inviter_device_ref','inviter_key_fingerprint','authorization_epoch','nonce','created_at','expires_at'];
export function parseDeviceInvitation(text,now=Date.now()){
 if(!Number.isSafeInteger(now)||now<0)throw Error('INVALID_INVITATION_CLOCK');
 if(typeof text!=='string'||new TextEncoder().encode(text).length>2048)throw Error('INVALID_DEVICE_INVITATION');
 let v;try{v=JSON.parse(text);}catch{throw Error('INVALID_DEVICE_INVITATION');}
 const keys=[...text.matchAll(/"((?:\\.|[^"\\])*)"\s*:/g)].map(m=>JSON.parse(`"${m[1]}"`));
 if(!v||Array.isArray(v)||keys.length!==fields.length||new Set(keys).size!==fields.length||Object.keys(v).length!==fields.length||fields.some(k=>!Object.hasOwn(v,k))||v.protocol!=='imortal-device-invitation-v1')throw Error('INVALID_DEVICE_INVITATION');
 for(const k of ['invitation_ref','account_ref','inviter_device_ref','inviter_key_fingerprint','nonce'])if(typeof v[k]!=='string'||!/^[a-f0-9]{64}$/.test(v[k]))throw Error('INVALID_DEVICE_INVITATION');
 if(!Number.isSafeInteger(v.authorization_epoch)||v.authorization_epoch<0||![v.created_at,v.expires_at].every(Number.isSafeInteger)||v.created_at<0||v.created_at>now+30000||v.expires_at<=now||v.expires_at<=v.created_at||v.expires_at-v.created_at>300000)throw Error('EXPIRED_DEVICE_INVITATION');
 return Object.freeze(Object.fromEntries(fields.map(k=>[k,v[k]])));
}
export function drawDeviceInvitation(canvas,invitation,encoder){
 const text=JSON.stringify(parseDeviceInvitation(JSON.stringify(invitation)));if(typeof encoder!=='function')throw Error('QR_ENCODER_REQUIRED');
 const qr=encoder(0,'M');qr.addData(text,'Byte');qr.make();const count=qr.getModuleCount(),scale=6,quiet=4;canvas.width=canvas.height=(count+quiet*2)*scale;
 const ctx=canvas.getContext('2d');ctx.fillStyle='#fff';ctx.fillRect(0,0,canvas.width,canvas.height);ctx.fillStyle='#000';
 for(let y=0;y<count;y++)for(let x=0;x<count;x++)if(qr.isDark(y,x))ctx.fillRect((x+quiet)*scale,(y+quiet)*scale,scale,scale);
}
