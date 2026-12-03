import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {JSDOM} from 'jsdom';
import {chainId,explorer,networkName,otherWalletNetwork,otherWireChainId,walletNetwork,wireChainId} from './I_Mortal-manual-transfer-fixture-network.mjs';
import {CorroboratedEvmTransferReader} from '../local-trading-agent/src/I_Mortal-corroborated-uniswap-receipt.mjs';
import {EvmTransferHistoryVerifier} from '../local-trading-agent/src/I_Mortal-evm-transfer-history-verifier.mjs';
import {ProtectedTransactionHistorySource} from '../local-trading-agent/src/I_Mortal-protected-history-source.mjs';
import {verifiedSettlementIds} from '../local-trading-agent/src/I_Mortal-transaction-record.mjs';
import {UniswapHistoryRpcSource} from '../local-trading-agent/src/I_Mortal-uniswap-history-rpc-source.mjs';

const web=new URL('../account-authentication-host/wwwroot/',import.meta.url);
const {window}=new JSDOM(await readFile(new URL('wallet.html',web),'utf8'),{url:'https://localhost/wallet.html'});
const owner={accountId:'fixture-account',agentId:'fixture-agent',ownerDeviceId:'fixture-device',sessionId:'fixture-session'};
const [sender,wallet,token]=['a','b','c'].map(character=>'0x'+character.repeat(40));
const transactionHash='0x'+'1'.repeat(64),blockHash='0x'+'2'.repeat(64),blockNumber=10;
const record={id:'fixture-receive',type:'receive',status:'confirmed',network:networkName,asset:'USDC',amount:'1.25',direction:'in',
 from:sender,to:wallet,tokenContract:token,reference:transactionHash,origin:'external',mode:'live',amountFormat:'display',
 fees:[],createdAt:1000,updatedAt:2000,chainSettlement:{chainId,transactionHash,blockNumber,blockHash,confirmedAt:2000}};
const addressWord=value=>value.slice(2).padStart(64,'0');
const amountWord=(1250000n).toString(16).padStart(64,'0');
const transaction={chainId:wireChainId,hash:transactionHash,blockHash,blockNumber:'0xa',from:sender,to:token,value:'0x0',
 input:'0xa9059cbb'+addressWord(wallet)+amountWord};
const receipt={blockHash,blockNumber:'0xa',transactionHash,from:sender,to:token,status:'0x1',logs:[
 {blockHash,blockNumber:'0xa',transactionHash,removed:false,address:token,logIndex:'0x1',data:'0x'+amountWord,topics:[
  '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef','0x'+addressWord(sender),'0x'+addressWord(wallet)]},
]};
const block={hash:blockHash,number:'0xa',timestamp:'0x2'};
let finalized=false,ownsWallet=false,sessionCurrent=true;
let witnessChainId=wireChainId,wrongChainDenials=0;
const reads=[0,0];
const rpc=peer=>new UniswapHistoryRpcSource(chainId,{exchange({jsonrpc,id,method,params}){
 reads[peer]++;
 let result;
 switch(method){
  case 'eth_chainId':assert.deepEqual(params,[]);result=peer===1?witnessChainId:wireChainId;break;
  case 'eth_getTransactionByHash':assert.deepEqual(params,[transactionHash]);result=transaction;break;
  case 'eth_getTransactionReceipt':assert.deepEqual(params,[transactionHash]);result=receipt;break;
  case 'eth_getBlockByNumber':
   assert.equal(params[1],false);assert.ok(['0xa','finalized'].includes(params[0]));
   result=params[0]==='finalized'&&!finalized?{...block,number:'0x9'}:block;
   break;
  default:assert.fail('Unexpected receive RPC method');
 }
 return {jsonrpc,id,result};
}});
const chain=new CorroboratedEvmTransferReader(rpc(0),rpc(1));
const verifier=new EvmTransferHistoryVerifier(chain,{ownsAddress(caller,query){
 assert.deepEqual({...caller},owner);
 assert.deepEqual(query,{chainId,address:wallet});
 return ownsWallet;
}},{readToken(query){
 assert.deepEqual(query,{chainId,contract:token});
 return {...query,symbol:'USDC',decimals:6};
}});
const history=new ProtectedTransactionHistorySource({requireCurrent:()=>sessionCurrent},{readPage(caller,{page}){
 assert.deepEqual({...caller},owner);
 const {accountId,ownerDeviceId,sessionId}=owner;
 return {accountId,ownerDeviceId,sessionId,page,hasMore:false,transactions:[record]};
}},verifier);

try{
 for(const key of ['window','document','location','localStorage','Event','CustomEvent'])globalThis[key]=key==='window'?window:window[key];
 window.HTMLDialogElement.prototype.showModal=function(){this.open=true;};
 window.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new Event('close'));};
 let walletReply={address:wallet,deviceEnrollmentVerified:false,canReceive:true,network:walletNetwork};
 let walletReads=0,historyReads=0,failure;
 globalThis.fetch=async(path,options)=>{
  try{
   if(path==='/auth/web/csrf')return {ok:true,json:async()=>({token:'fixture-csrf'})};
   assert.equal(path,'/auth/web/wallet');
   assert.equal(options.method,'POST');
   assert.deepEqual(JSON.parse(options.body),{network:walletNetwork});
   assert.equal(options.headers['X-CSRF-Token'],'fixture-csrf');
   walletReads++;
   return {ok:true,json:async()=>walletReply};
  }catch(error){failure=error;throw error;}
 };
 let listener;
 globalThis.chrome=window.chrome={webview:{addEventListener:(_,callback)=>{listener=callback;},postMessage:message=>{
  void (async()=>{
   const {channel,id,method,payload}=message;
   assert.equal(method,'transaction-history','Receive must not request signing or submission');
   historyReads++;
   let synchronization='verified-source',ids=[];
   try{
    const verified=await history.readVerified(owner,payload);
    ids=verifiedSettlementIds(verified.transactions,[record]);
   }catch(error){
    assert.ok(!finalized||!sessionCurrent||witnessChainId!==wireChainId);
    assert.equal(error.message,'VERIFIED_TRANSACTION_SOURCE_REQUIRED');
    if(witnessChainId!==wireChainId)wrongChainDenials++;
    synchronization='unavailable';
   }
   listener({data:{channel,id,ok:true,result:{transactions:[record],hasMore:false,synchronization,verifiedSettlementIds:ids}}});
  })().catch(error=>{
   failure=error;
   listener({data:{channel:message.channel,id:message.id,ok:false,error:'EXCHANGE_CONNECTION_FAILED'}});
  });
 }}};
 const {bindWalletExecution}=await import(new URL('wallet-execution-ui.js',web));
 await import(new URL('wallet-transactions.js',web));
 bindWalletExecution({getAction:()=>'receive',getSend:()=>assert.fail('Receive has no send intent'),getSwap:()=>null});
 const $=id=>document.getElementById(id);
 const settle=async(predicate,label)=>{
  for(let i=0;i<100&&!predicate()&&!failure;i++)await new Promise(resolve=>setTimeout(resolve,5));
  if(failure)throw failure;
  assert.ok(predicate(),label);
 };
 const networkSelect=$('transaction-network'),receive=$('receive-address'),copy=receive.querySelector('button');
 networkSelect.append(new window.Option(networkName,walletNetwork));
 networkSelect.value=walletNetwork;
 const openReceive=()=>window.dispatchEvent(new Event('imortal-transaction-open'));
 openReceive();
 await settle(()=>walletReads===1&&receive.textContent.includes('No verified receiving address'),'Unenrolled wallet check did not settle');
 assert.equal(receive.textContent.includes(wallet),false);
 assert.equal(copy.hidden,true);
 walletReply={...walletReply,deviceEnrollmentVerified:true,network:otherWalletNetwork};
 openReceive();
 await settle(()=>walletReads===2&&receive.textContent.includes('No verified receiving address'),'Wrong-chain wallet check did not settle');
 assert.equal(copy.hidden,true);
 walletReply={...walletReply,network:walletNetwork,canTransact:false};
 openReceive();
 await settle(()=>receive.querySelector('p').textContent===wallet,'Verified receiving address unavailable');
 assert.equal(copy.hidden,false);
 assert.equal($('transaction-prepare').hidden,true);

 const refresh=async count=>{
  $('transactions-refresh').click();
  await settle(()=>historyReads===count&&!$('transactions-refresh').disabled,'Deposit history did not settle');
 };
 await refresh(1);
 assert.equal($('transaction-history').children.length,0);
 assert.ok(reads.every(count=>count>0));
 finalized=true;
 await refresh(2);
 assert.equal($('transaction-history').children.length,0);
 ownsWallet=true;
 witnessChainId=otherWireChainId;
 await refresh(3);
 assert.equal(wrongChainDenials,1);
 assert.equal($('transaction-history').children.length,0);
 witnessChainId=wireChainId;
 await refresh(4);
 assert.equal($('transaction-history').children.length,1);
 $('transaction-history').firstElementChild.click();
 const content=$('transaction-receipt-content');
 assert.match(content.textContent,/1\.25 USDC/);
 assert.ok(content.textContent.includes(sender)&&content.textContent.includes(wallet)&&content.textContent.includes(token));
 assert.ok(content.textContent.includes(blockHash));
 assert.equal(content.querySelector('a').href,explorer+transactionHash);
 assert.doesNotMatch(content.textContent,/Deducted \/ confirmed/);

 sessionCurrent=false;
 window.dispatchEvent(new Event('imortal-account-access-lost'));
 assert.equal(receive.textContent.includes(wallet),false);
 assert.equal(copy.hidden,true);
 assert.equal($('transaction-history').children.length,0);
 assert.equal($('transaction-receipt-dialog').open,false);
 console.log(`${networkName} ERC-20 receive passed address verification, finality, account ownership, receipt, and account-access loss checks.`);
}finally{
 window.dispatchEvent(new window.Event('pagehide'));
 window.close();
}
