import {providerConfiguration} from './I_Mortal-provider-configuration.mjs';
import {requireProviderTransport} from './I_Mortal-provider-transport.mjs';
import {BNKR_BASE_TOKEN} from './bankr-club.mjs';
import {readBoundedResponseJson} from './I_Mortal-bounded-response.mjs';
const address=/^0x[0-9a-f]{40}$/i,hash=/^0x[0-9a-f]{64}$/i,hex=/^0x[0-9a-f]{1,64}$/i;
const transferTopic='0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
// Fixed official Base RPC; no browser-supplied RPC, chain, token or destination.
export class BankrBaseReader{
 #fetch;
 constructor(options={}){const {fetchImpl}=providerConfiguration(options,['fetchImpl']);this.#fetch=fetchImpl;}
 async #rpc(method,params){
  requireProviderTransport(this.#fetch);
  try{
  const response=await this.#fetch('https://mainnet.base.org',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method,params}),redirect:'error',credentials:'omit',signal:AbortSignal.timeout(15000)});
  if(!response.ok)throw Error();
  const data=await readBoundedResponseJson(response,{maximum:262144,timeoutMs:15000});if(data.error||data.id!==1||data.jsonrpc!=='2.0')throw Error();return data.result;
 }catch{throw Error('BANKR_CLUB_CHAIN_UNAVAILABLE');}}
 async #chain(){if(await this.#rpc('eth_chainId',[])!=='0x2105')throw Error('BANKR_CLUB_CHAIN_UNAVAILABLE');}
 async chain(){return this.#chain();}
 async balance(wallet){if(typeof wallet!=='string'||!address.test(wallet))throw Error('BANKR_CLUB_INVALID_REQUEST');await this.#chain();const value=await this.#rpc('eth_call',[{to:BNKR_BASE_TOKEN,data:'0x70a08231'+wallet.slice(2).toLowerCase().padStart(64,'0')},'latest']);if(typeof value!=='string'||!/^0x[0-9a-f]{64}$/i.test(value))throw Error('BANKR_CLUB_CHAIN_UNAVAILABLE');return BigInt(value).toString();}
 async confirmedTransfer(request){
  const {reference,recipient,amountUnits}=providerConfiguration(request,['reference','recipient','amountUnits'],'BANKR_CLUB_INVALID_REQUEST');
  if(typeof reference!=='string'||!hash.test(reference)||typeof recipient!=='string'||!address.test(recipient)||typeof amountUnits!=='string'||!/^[1-9]\d{0,77}$/.test(amountUnits)||BigInt(amountUnits)>=(1n<<256n))throw Error('BANKR_CLUB_INVALID_REQUEST');await this.#chain();
  const receipt=await this.#rpc('eth_getTransactionReceipt',[reference]);if(receipt===null)return false;
  if(!receipt||receipt.status!=='0x1'||typeof receipt.transactionHash!=='string'||receipt.transactionHash.toLowerCase()!==reference.toLowerCase()||typeof receipt.blockHash!=='string'||!hash.test(receipt.blockHash)||typeof receipt.blockNumber!=='string'||!hex.test(receipt.blockNumber))throw Error('BANKR_CLUB_FUNDING_UNVERIFIED');
  const head=await this.#rpc('eth_blockNumber',[]);if(typeof head!=='string'||!hex.test(head)||BigInt(head)<BigInt(receipt.blockNumber)+1n)return false;
  const block=await this.#rpc('eth_getBlockByNumber',[receipt.blockNumber,false]);if(typeof block?.hash!=='string'||block.hash.toLowerCase()!==receipt.blockHash.toLowerCase())throw Error('BANKR_CLUB_FUNDING_UNVERIFIED');
  const events=(Array.isArray(receipt.logs)?receipt.logs:[]).filter(log=>log&&log.removed!==true&&typeof log.address==='string'&&log.address.toLowerCase()===BNKR_BASE_TOKEN&&Array.isArray(log.topics)&&log.topics.length===3&&log.topics[0]===transferTopic&&typeof log.topics[2]==='string'&&log.topics[2].toLowerCase()==='0x'+recipient.slice(2).toLowerCase().padStart(64,'0')&&typeof log.data==='string'&&/^0x[0-9a-f]{64}$/i.test(log.data));
  if(events.length!==1||BigInt(events[0].data)!==BigInt(amountUnits))throw Error('BANKR_CLUB_FUNDING_UNVERIFIED');return true;
 }
}
