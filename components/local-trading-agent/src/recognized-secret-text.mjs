// Bounded recognition only. Public wordlist and formats are not signing keys.
// Arbitrary scalars, encryption and steganography cannot be classified here.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import words from './bip39-english-public.json' with {type:'json'};
const hash=value=>createHash('sha256').update(value).digest();
if(words.length!==2048||new Set(words).size!==2048||hash(Buffer.from(JSON.stringify(words))).toString('hex')!=='beca1866ca77586cf9c7956d6c101031a981c39a0da18e482a3e2d2eb1650b8e')throw Error('PUBLIC_SECRET_FORMAT_WORDLIST_INVALID');
const index=new Map(words.map((word,i)=>[word,i]));
const alphabet='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
// Public Bitcoin mainnet/testnet version bytes from BIP-32 / SLIP-132.
const extendedPrivateVersions=new Set(['0488ade4','049d7878','04b2430c','0295b005','02aa7a99',
 '04358394','044a4e28','045f18bc','024285b5','02575048']);
function decodeBase58(token){
 if(token.length>128)throw Error('SECRET_TEXT_SCAN_INCOMPLETE');
 let n=0n;for(const c of token){const digit=alphabet.indexOf(c);if(digit<0)return null;n=n*58n+BigInt(digit);}
 const hex=n.toString(16),body=n===0n?Buffer.alloc(0):Buffer.from(hex.length%2?'0'+hex:hex,'hex');
 const result=Buffer.concat([Buffer.alloc(token.match(/^1*/)[0].length),body]);body.fill(0);return result;
}
function checksumValid(raw){return hash(hash(raw.subarray(0,-4))).subarray(0,4).equals(raw.subarray(-4));}
function extendedPrivate(raw){
 return raw.length===82&&extendedPrivateVersions.has(raw.subarray(0,4).toString('hex'))&&raw[45]===0&&checksumValid(raw);
}
function mnemonic(tokens){
 let bits=0n;
 for(const token of tokens){const n=index.get(token.toLowerCase());if(n===undefined)return false;bits=(bits<<11n)|BigInt(n);}
 const size=tokens.length*11/33,entropyBits=tokens.length*11-size;
 const entropy=Buffer.from((bits>>BigInt(size)).toString(16).padStart(entropyBits/4,'0'),'hex');
 return Number(bits&((1n<<BigInt(size))-1n))===(hash(entropy)[0]>>(8-size));
}
function wif(token){
 const raw=decodeBase58(token);if(!raw)return false;
 try{return [37,38].includes(raw.length)&&[128,239].includes(raw[0])&&(raw.length===37||raw.at(-5)===1)&&checksumValid(raw);}
 finally{raw.fill(0);}
}
export function recognizedSolanaKeypair(value){
 // Conservative shape recognition, NOT key validation. Never import/derive a key.
 if(!value||types.isProxy(value)||!Array.isArray(value)||Object.getPrototypeOf(value)!==Array.prototype)return false;
 if(Object.getOwnPropertyDescriptor(value,'length')?.value!==64)return false;
 for(let i=0;i<64;i++){
  const entry=Object.getOwnPropertyDescriptor(value,String(i));if(!entry||!Object.hasOwn(entry,'value')||!Number.isInteger(entry.value)||entry.value<0||entry.value>255)return false;
 }
 return true;
}
function privateDerLike(raw){
 // Read only bounded TLV headers. Public SPKI/cert sequences are not private
 // solely because they are ASN.1. Unknown scalars cannot be classified here.
 if(raw.length<16||raw[0]!==0x30)return false;
 const tlv=(at,limit)=>{
  if(at+2>limit)return null;const tag=raw[at++];let size=raw[at++];
  if(size&128){const n=size&127;if(n<1||n>4||at+n>limit||raw[at]===0)return null;size=0;for(let i=0;i<n;i++)size=size*256+raw[at++];if(size<128)return null;}
  if(size>limit-at)return null;return {tag,start:at,end:at+size,size};
 };
 const outer=tlv(0,raw.length);if(!outer||outer.end!==raw.length)return false;
 const first=tlv(outer.start,outer.end);if(!first)return false;
 const second=tlv(first.end,outer.end);if(!second)return false;
 if(first.tag===0x30&&second.tag===0x04&&second.end===outer.end)return true; // encrypted PKCS8-like
 if(first.tag!==0x02||first.size!==1||raw[first.start]>1)return false;
 if(second.tag===0x04||second.tag===0x02)return true; // SEC1/RSA-private-like
 const third=second.tag===0x30?tlv(second.end,outer.end):null;
 return third?.tag===0x04; // PKCS8-like; no key object is created
}
export function recognizedSecretText(text){
 if(typeof text!=='string'||text.length>18000)throw Error('SECRET_TEXT_SCAN_INCOMPLETE');
 const queue=[[Buffer.from(text),0]],seen=new Set();let candidates=0,bytes=0;
 while(queue.length){
  const [raw,depth]=queue.pop(),fingerprint=hash(raw).toString('hex');if(seen.has(fingerprint))continue;seen.add(fingerprint);
  if(++candidates>256||(bytes+=raw.length)>262000)throw Error('SECRET_TEXT_SCAN_INCOMPLETE');
  const view=raw.toString('utf8');
  if(/trade_[a-f0-9]{64}/i.test(view))return true; // Known agent bearer format, never a public fingerprint.
  if(/-----BEGIN (?:(?:[A-Z0-9]+ )*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----/.test(view)||/\b(?:bk|ocv|plt)_[a-z0-9_-]{12,}\b|\bBearer\s+[a-z0-9._~-]{12,}/i.test(view))return true;
  if(privateDerLike(raw))return true;
  // Decoded opaque 64-byte blobs are ambiguous. Do not import them to decide.
  // Keep ordinary textual fingerprints usable; raw scalar secrets are not detectable.
  if(depth>0&&raw.length===64&&!/^[a-f0-9]{64}$/i.test(view))return true;
  if(extendedPrivate(raw))return true;
  if(/^\s*\{/.test(view)){
   let value;try{value=JSON.parse(view);}catch{}
   if(value&&(['RSA','EC','OKP'].includes(value.kty)&&Object.hasOwn(value,'d')||value.kty==='oct'&&Object.hasOwn(value,'k')))return true;
  }
  for(const match of view.matchAll(/\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\]/g)){
   let value;try{value=JSON.parse(match[0]);}catch{continue;}if(recognizedSolanaKeypair(value))return true;
  }
  for(const match of view.matchAll(/\b[1-9A-HJ-NP-Za-km-z]{51,52}\b/g))if(wif(match[0]))return true;
  for(const match of view.matchAll(/(?<![A-Za-z0-9_])([1-9A-HJ-NP-Za-km-z]{64,128})(?![A-Za-z0-9_])/g)){
   const decoded=decodeBase58(match[1]);if(!decoded)continue;
   try{if(extendedPrivate(decoded)||decoded.length===64&&recognizedSolanaKeypair([...decoded]))return true;}
   finally{decoded.fill(0);}
  }
  for(const match of view.matchAll(/\b[a-z]+(?:[ \t\r\n]+[a-z]+){11,}\b/gi)){
   const tokens=match[0].split(/\s+/);if(tokens.length>4096)throw Error('SECRET_TEXT_SCAN_INCOMPLETE');
   for(let i=0;i+12<=tokens.length;i++)for(const length of [12,15,18,21,24])if(i+length<=tokens.length&&mnemonic(tokens.slice(i,i+length)))return true;
  }
  if(depth>=2)continue;
  for(const match of view.matchAll(/(?<![a-z0-9_+/=-])([a-z0-9_+/-]{40,16384}={0,2})(?![a-z0-9_+/=-])/gi))queue.push([Buffer.from(match[1],'base64'),depth+1]);
  for(const match of view.matchAll(/(?<![\da-f])(?:0x)?([\da-f]{64,32768})(?![\da-f])/gi))if(match[1].length%2===0)queue.push([Buffer.from(match[1],'hex'),depth+1]);
 }
 return false;
}
