// Native-only attested gateway. It accepts structured Robinhood requests, never
// PEMs/seeds or generic byte signing. Real channel/root verification is a
// deployment dependency; supplying callbacks is not hardware attestation.
import {createPublicKey,verify} from 'node:crypto';
import {requireAcceptedTreasuryJitSigning} from './treasury-jit-signing.mjs';
import {digest} from './I_Mortal-public-canonical.mjs';
const hex=/^[a-f0-9]{64}$/;
export function validRobinhoodBinding(c){return c&&Object.keys(c).sort().join(',')==='apiKey,bindingRef,publicKey'&&typeof c.apiKey==='string'&&/^[A-Za-z0-9_-]{1,256}$/.test(c.apiKey)&&typeof c.bindingRef==='string'&&hex.test(c.bindingRef)&&typeof c.publicKey==='string'&&hex.test(c.publicKey);}
export function createRobinhoodTeeSigner(options){
 // I_Mortal CEX signing remains on hold; deny before credentials or gateway access.
 requireAcceptedTreasuryJitSigning();
 const {credentials,gateway,grant,clock=Date.now}=options;
 if(!validRobinhoodBinding(credentials)||!gateway?.verifyCurrentChannel||!gateway?.signRequest)throw Error('PROTECTED_EXCHANGE_SIGNER_REQUIRED');
 // Never propagate provider exceptions: they may contain credentials or diagnostics.
 const protectedCall=async(operation)=>{try{return await operation();}catch{throw Error('PROTECTED_EXCHANGE_SIGNER_REQUIRED');}};
 const binding=structuredClone(credentials),scope=structuredClone(grant);
 const publicKey=createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),Buffer.from(binding.publicKey,'hex')]),format:'der',type:'spki'});
 return async({timestamp,method,path,body})=>{
  const order='/api/v1/crypto/trading/orders/',id='[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}';
  if(typeof timestamp!=='string'||!/^\d{1,12}$/.test(timestamp)||String(Number(timestamp))!==timestamp||typeof body!=='string'||Buffer.byteLength(body)>4096||typeof path!=='string'||!(method==='GET'&&(path==='/api/v1/crypto/trading/accounts/'||new RegExp('^'+order+id+'/$').test(path))&&body===''||method==='POST'&&(path===order||new RegExp('^'+order+id+'/cancel/$').test(path)&&body==='')))throw Error('ROBINHOOD_TEE_REQUEST_REJECTED');
  const request=Object.freeze({protocol:'imortal-robinhood-sign-v1',binding_ref:binding.bindingRef,timestamp:Number(timestamp),method,path,body});
  const current=async()=>{
   const now=Math.floor(clock()/1000);
   if(!Number.isSafeInteger(request.timestamp)||now<request.timestamp||now-request.timestamp>30||await protectedCall(()=>gateway.verifyCurrentChannel(structuredClone(scope),request))!==true)throw Error('PROTECTED_EXCHANGE_SIGNER_REQUIRED');
  };
  await current();
  const result=await protectedCall(async()=>structuredClone(await gateway.signRequest(structuredClone(scope),request)));
  await current();
  if(!result||Object.keys(result).sort().join(',')!=='protocol,request_digest,signature'||result.protocol!=='imortal-robinhood-signature-v1'||result.request_digest!==digest(request)||typeof result.signature!=='string')throw Error('ROBINHOOD_TEE_SIGNATURE_REJECTED');
  const signature=Buffer.from(result.signature,'base64');
  const message=Buffer.from(binding.apiKey+timestamp+path+method+body);
  if(signature.length!==64||signature.toString('base64')!==result.signature||!verify(null,message,publicKey,signature))throw Error('ROBINHOOD_TEE_SIGNATURE_REJECTED');
  return signature;
 };
}
