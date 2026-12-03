export const paymentNetworks=Object.freeze({ethereum:{name:'Ethereum',asset:'ETH',chainId:1},base:{name:'Base',asset:'ETH',chainId:8453},arbitrum:{name:'Arbitrum',asset:'ETH',chainId:42161}});
export function parsePayment(raw,now=Date.now()){
 if(typeof raw!=='string'||raw.length>1024||raw.includes('\\'))throw Error('Invalid I-Mortal payment QR.');
 const keys=[...raw.matchAll(/"([^"\\]*)"\s*:/g)].map(match=>match[1]);
 const fields=['protocol','version','network','recipient','amount','expiresAt','requestId'];
 if(keys.length!==fields.length||new Set(keys).size!==fields.length||!fields.every(key=>keys.includes(key)))throw Error('Unexpected payment fields.');
 const value=JSON.parse(raw);
 if(!value||Array.isArray(value)||Object.keys(value).length!==fields.length||!fields.every(key=>Object.hasOwn(value,key))||value.protocol!=='I-MORTAL/PAYMENT'||value.version!==1||typeof value.network!=='string'||!Object.hasOwn(paymentNetworks,value.network)||typeof value.recipient!=='string'||!/^0x[0-9a-fA-F]{40}$/.test(value.recipient)||/^0x0{40}$/i.test(value.recipient)||typeof value.amount!=='string'||(value.amount!==''&&(! /^(?:0|[1-9]\d{0,11})(?:\.\d{1,18})?$/.test(value.amount)||!/[1-9]/.test(value.amount)))||!Number.isSafeInteger(value.expiresAt)||value.expiresAt<=now||value.expiresAt>now+15*60*1000||typeof value.requestId!=='string'||! /^[a-f0-9]{32}$/.test(value.requestId))throw Error('Invalid or expired payment request. Check the network, recipient and amount.');
 return Object.freeze(Object.fromEntries(fields.map(key=>[key,value[key]])));
}
export function createPayment(network,recipient,amount,now=Date.now()){
 const bytes=crypto.getRandomValues(new Uint8Array(16));
 return parsePayment(JSON.stringify({protocol:'I-MORTAL/PAYMENT',version:1,network,recipient,amount,expiresAt:now+10*60*1000,requestId:[...bytes].map(b=>b.toString(16).padStart(2,'0')).join('')}),now);
}
export function drawPayment(canvas,request,encoder){
 if(typeof encoder!=='function')throw Error('QR display unavailable.');
 const qr=encoder(0,'M');qr.addData(JSON.stringify(parsePayment(JSON.stringify(request))),'Byte');qr.make();
 const count=qr.getModuleCount(),scale=5,quiet=4;canvas.width=canvas.height=(count+quiet*2)*scale;
 const context=canvas.getContext('2d');if(!context)throw Error('QR display unavailable.');context.fillStyle='#fff';context.fillRect(0,0,canvas.width,canvas.height);context.fillStyle='#000';
 for(let row=0;row<count;row++)for(let col=0;col<count;col++)if(qr.isDark(row,col))context.fillRect((col+quiet)*scale,(row+quiet)*scale,scale,scale);
}
