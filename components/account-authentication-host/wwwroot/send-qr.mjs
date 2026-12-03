import {parsePayment} from './payment-code.mjs';
const evmChains={ethereum:1,eth:1,base:8453,arbitrum:42161,optimism:10,polygon:137};
export async function recipientFromQr(raw,network){
 if(typeof raw!=='string'||raw.length>2048)throw Error('Invalid wallet QR.');
 raw=raw.trim();
 if(raw.startsWith('{')){const request=parsePayment(raw);if((evmChains[request.network]??request.network)!==(evmChains[network]??network))throw Error('QR network does not match the selected network.');return request.recipient;}
 if(Object.hasOwn(evmChains,network)){
  let address=raw;
  if(raw.startsWith('ethereum:')){
   // Payment calls, amounts and unknown parameters are never imported as transaction instructions.
   const match=/^ethereum:(?:pay-)?(0x[\da-fA-F]{40})(?:@(\d+))?$/.exec(raw);
   if(!match)throw Error('Scan a plain receiving address QR. Contract calls and payment instructions are not supported here.');
   if(match[2]&&Number(match[2])!==evmChains[network])throw Error('QR network does not match the selected network.');address=match[1];
  }
  if(!/^0x[\da-fA-F]{40}$/.test(address)||/^0x0{40}$/i.test(address))throw Error('QR is not a valid receiving address for this network.');return address;
 }
 if(network==='bitcoin'){
  const address=raw.replace(/^bitcoin:/,'');
  if(!await validBitcoin(address))throw Error('Invalid Bitcoin receiving address or unsupported payment instructions.');return address;
 }
 if(network==='solana'){
  raw=raw.replace(/^solana:/,'');
  let value=0n;const alphabet='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  if(!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(raw))throw Error('Scan a Solana receiving address.');
  for(const char of raw)value=value*58n+BigInt(alphabet.indexOf(char));
  let bytes=0;for(let n=value;n>0n;n>>=8n)bytes++;
  bytes+=(raw.match(/^1*/)?.[0].length??0);if(bytes!==32||value===0n)throw Error('Invalid Solana receiving address.');return raw;
 }
 throw Error('QR scanning is not supported for this network yet. Enter and verify the recipient address manually.');
}

async function validBitcoin(address){
 const alphabet='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
 if(/^[13][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(address)){
  let value=0n;for(const char of address)value=value*58n+BigInt(alphabet.indexOf(char));
  const bytes=[];for(;value>0n;value>>=8n)bytes.unshift(Number(value&255n));
  for(const char of address){if(char!=='1')break;bytes.unshift(0);}
  if(bytes.length!==25||![0,5].includes(bytes[0]))return false;
  const hash=new Uint8Array(await crypto.subtle.digest('SHA-256',await crypto.subtle.digest('SHA-256',new Uint8Array(bytes.slice(0,21)))));
  return bytes.slice(21).every((byte,index)=>byte===hash[index]);
 }
 if(address.length>90||address!==address.toLowerCase()&&address!==address.toUpperCase())return false;
 address=address.toLowerCase();if(!address.startsWith('bc1'))return false;
 const chars='qpzry9x8gf2tvdw0s3jn54khce6mua7l',data=[...address.slice(3)].map(char=>chars.indexOf(char));
 if(data.length<7||data.some(value=>value<0)||data[0]>16)return false;
 const generators=[0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3];let check=1;
 for(const value of [3,3,0,2,3,...data]){const high=check>>>25;check=((check&0x1ffffff)<<5)^value;for(let i=0;i<5;i++)if((high>>>i)&1)check^=generators[i];}
 if((check>>>0)!==(data[0]===0?1:0x2bc830a3))return false;
 let accumulator=0,bits=0,length=0;for(const value of data.slice(1,-6)){accumulator=((accumulator<<5)|value)&0xffff;bits+=5;while(bits>=8){bits-=8;length++;}}
 return bits<5&&((accumulator<<(8-bits))&255)===0&&length>=2&&length<=40&&(data[0]!==0||length===20||length===32);
}
