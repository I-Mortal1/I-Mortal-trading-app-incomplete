import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {JSDOM} from 'jsdom';
import {chainId,explorer,networkName,walletNetwork,wireChainId} from './I_Mortal-manual-transfer-fixture-network.mjs';
import {CorroboratedEvmTransferReader} from '../local-trading-agent/src/I_Mortal-corroborated-uniswap-receipt.mjs';
import {EvmTransferHistoryVerifier} from '../local-trading-agent/src/I_Mortal-evm-transfer-history-verifier.mjs';
import {ProtectedTransactionHistorySource} from '../local-trading-agent/src/I_Mortal-protected-history-source.mjs';
import {verifiedSettlementIds} from '../local-trading-agent/src/I_Mortal-transaction-record.mjs';
import {UniswapHistoryRpcSource} from '../local-trading-agent/src/I_Mortal-uniswap-history-rpc-source.mjs';

const web=new URL('../account-authentication-host/wwwroot/',import.meta.url);
const {window}=new JSDOM(await readFile(new URL('wallet.html',web),'utf8'),{url:'https://localhost/wallet.html'});
const owner={accountId:'fixture-account',agentId:'fixture-agent',ownerDeviceId:'fixture-device',sessionId:'fixture-session'};
const [wallet,destination,token,relayer,otherDestination]=['a','b','c','d','e'].map(character=>'0x'+character.repeat(40));
const transactionHash='0x'+'1'.repeat(64),blockHash='0x'+'2'.repeat(64),blockNumber=10;
const record={id:'fixture-send',type:'send',status:'confirmed',network:networkName,asset:'USDC',amount:'1.25',direction:'out',
 from:wallet,to:destination,tokenContract:token,reference:transactionHash,origin:'manual',mode:'live',amountFormat:'display',
 fees:[],createdAt:1000,updatedAt:2000,chainSettlement:{chainId,transactionHash,blockNumber,blockHash,confirmedAt:2000}};
const pending={...record,status:'pending'};
delete pending.chainSettlement;
const word=value=>value.toString(16).padStart(64,'0');
const addressWord=value=>value.slice(2).padStart(64,'0');
const transferCall='a9059cbb'+addressWord(destination)+word(1250000n);
// Fixed nonsigning bytes occupy the ABI signature field. No signer is invoked.
const filler='64'.repeat(64);
const input='0x8e6cb5aa'+addressWord(token)+word(0n)+word(160n)+word(62n)+word(288n)+
 word(68n)+transferCall.padEnd(192,'0')+word(64n)+filler;
const transaction={chainId:wireChainId,hash:transactionHash,blockHash,blockNumber:'0xa',from:relayer,to:wallet,value:'0x0',input};
const log={blockHash,blockNumber:'0xa',transactionHash,removed:false};
const receipt={blockHash,blockNumber:'0xa',transactionHash,from:relayer,to:wallet,status:'0x1',logs:[
 {...log,address:token,logIndex:'0x1',data:'0x'+word(1250000n),topics:[
  '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef','0x'+addressWord(wallet),'0x'+addressWord(destination)]},
 {...log,address:wallet,logIndex:'0x2',data:'0x'+word(0n)+word(17n),topics:[
  '0x33e3e57dafbcaa9d67e3e29d9d71d667f3803457e8a65826d9fbd828d8b312c5','0x'+addressWord(token)]},
]};
const block={hash:blockHash,number:'0xa',timestamp:'0x2'};
const readCounts=[0,0];
const rpc=peer=>new UniswapHistoryRpcSource(chainId,{exchange({jsonrpc,id,method,params}){
 readCounts[peer]++;
 let result;
 switch(method){
  case 'eth_chainId':assert.deepEqual(params,[]);result=wireChainId;break;
  case 'eth_getTransactionByHash':assert.deepEqual(params,[transactionHash]);result=transaction;break;
  case 'eth_getTransactionReceipt':assert.deepEqual(params,[transactionHash]);result=receipt;break;
  case 'eth_getBlockByNumber':
   assert.equal(params[1],false);assert.ok(['0xa','finalized'].includes(params[0]));result=block;break;
  default:assert.fail('Unexpected transfer RPC method');
 }
 return {jsonrpc,id,result};
}});
const chain=new CorroboratedEvmTransferReader(rpc(0),rpc(1));
const verifier=new EvmTransferHistoryVerifier(chain,{ownsAddress(caller,query){
 assert.deepEqual({...caller},owner);
 return query.chainId===chainId&&query.address===wallet;
}},{readToken(query){
 assert.deepEqual(query,{chainId,contract:token});
 return {...query,symbol:'USDC',decimals:6};
}});
let indexed=pending;
const history=new ProtectedTransactionHistorySource({requireCurrent:()=>true},{readPage(caller,{page}){
 assert.deepEqual({...caller},owner);
 const {accountId,ownerDeviceId,sessionId}=owner;
 return {accountId,ownerDeviceId,sessionId,page,hasMore:false,transactions:[indexed]};
}},verifier);

try{
 for(const key of ['window','document','location','localStorage','Event','CustomEvent'])globalThis[key]=key==='window'?window:window[key];
 window.HTMLDialogElement.prototype.showModal=function(){this.open=true;};
 window.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new Event('close'));};
 globalThis.fetch=()=>assert.fail('No network is used by this diagnostic');
 let listener,failure,prepared=0,submitted=0,historyReads=0;
 let recipient=destination;
 globalThis.chrome=window.chrome={webview:{addEventListener:(_,callback)=>{listener=callback;},postMessage:message=>{
  void (async()=>{
   const {channel,id,method,payload}=message;
   let result;
   switch(method){
    case 'chat-transaction-prepare':
     assert.deepEqual(payload,{intent:{action:'send',network:networkName,asset:token,amount:'1.25',recipient:destination}});
     result={requestId:'fixture-review-'+(++prepared),summary:`Fixture simulation: send 1.25 USDC on ${networkName} to ${destination}`,
      requiresFreshBiometric:true,submitted:false,expiresAt:Date.now()+60000};
     break;
    case 'chat-transaction-execute':
     assert.deepEqual(payload,{requestId:'fixture-review-2'});
     assert.equal(++submitted,1);
     result={submitted:true,status:'pending',reference:transactionHash};
     break;
    case 'transaction-history':{
     historyReads++;
     assert.equal(submitted,1);
     const verified=await history.readVerified(owner,payload);
     result={transactions:[indexed],hasMore:false,synchronization:'verified-source',
      verifiedSettlementIds:verifiedSettlementIds(verified.transactions,[indexed])};
     assert.equal(JSON.stringify(result).includes(filler),false);
     break;
    }
    default:assert.fail('Unexpected native request');
   }
   listener({data:{channel,id,ok:true,result}});
  })().catch(error=>{
   failure=error;
   listener({data:{channel:message.channel,id:message.id,ok:false,error:'EXCHANGE_CONNECTION_FAILED'}});
  });
 }}};
 const {bindWalletExecution}=await import(new URL('wallet-execution-ui.js',web));
 await import(new URL('wallet-transactions.js',web));
 bindWalletExecution({getAction:()=>'send',getSwap:()=>null,getSend:()=>({
  action:'send',network:walletNetwork,token:{symbol:'USDC',network:walletNetwork,address:token},amount:'1.25',recipient,
 })});
 const $=id=>document.getElementById(id);
 const settle=async(predicate,label)=>{
  for(let i=0;i<100&&!predicate()&&!failure;i++)await new Promise(resolve=>setTimeout(resolve,5));
  if(failure)throw failure;
  assert.ok(predicate(),label);
 };
 $('transaction-prepare').click();
 const review=$('wallet-execution-review'),approve=review.querySelector('.primary');
 await settle(()=>review.open,'First send review unavailable');
 assert.ok(review.textContent.includes('1.25 USDC on '+networkName));
 assert.ok(review.textContent.includes(destination));
 recipient=otherDestination;
 $('transaction-dialog').dispatchEvent(new Event('input'));
 assert.equal(review.open,false);
 approve.click();
 assert.equal(submitted,0);

 recipient=destination;
 $('transaction-prepare').click();
 await settle(()=>review.open,'Fresh send review unavailable');
 approve.click();
 await settle(()=>historyReads===1&&!$('transactions-refresh').disabled,'Submission history unavailable');
 assert.match(review.textContent,/Submitted for blockchain verification/);
 assert.equal($('transaction-history').children.length,0);
 assert.deepEqual(readCounts,[0,0]);

 indexed={...record,to:otherDestination};
 $('transactions-refresh').click();
 await settle(()=>historyReads===2&&!$('transactions-refresh').disabled,'Wrong-recipient check did not settle');
 assert.equal($('transaction-history').children.length,0);
 assert.ok(readCounts.every(count=>count>0));

 indexed=record;
 $('transactions-refresh').click();
 await settle(()=>$('transaction-history').children.length===1,'Verified send did not appear');
 $('transaction-history').firstElementChild.click();
 const content=$('transaction-receipt-content');
 assert.ok($('transaction-receipt-dialog').open);
 assert.match(content.textContent,/1\.25 USDC/);
 assert.ok(content.textContent.includes(destination)&&content.textContent.includes(token)&&content.textContent.includes(blockHash));
 assert.equal(content.querySelector('a').href,explorer+transactionHash);
 assert.equal(content.textContent.includes(filler),false);
 assert.equal(submitted,1);
 console.log(`Manual ${networkName} contract-wallet send passed review invalidation, pending and wrong-recipient denial, and verified receipt display.`);
}finally{
 window.dispatchEvent(new window.Event('pagehide'));
 window.close();
}
