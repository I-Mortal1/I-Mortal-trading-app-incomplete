import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {JSDOM} from 'jsdom';
import {CorroboratedUniswapV3ReceiptReader} from '../local-trading-agent/src/I_Mortal-corroborated-uniswap-receipt.mjs';
import {EvmTransferHistoryVerifier} from '../local-trading-agent/src/I_Mortal-evm-transfer-history-verifier.mjs';
import {ProtectedTransactionHistorySource} from '../local-trading-agent/src/I_Mortal-protected-history-source.mjs';
import {verifiedSettlementIds} from '../local-trading-agent/src/I_Mortal-transaction-record.mjs';
import {UniswapHistoryRpcSource} from '../local-trading-agent/src/I_Mortal-uniswap-history-rpc-source.mjs';
import {UniswapV3SwapEvidence} from '../local-trading-agent/src/I_Mortal-uniswap-v3-swap-evidence.mjs';

const web=new URL('../account-authentication-host/wwwroot/',import.meta.url);
const {window}=new JSDOM(await readFile(new URL('wallet.html',web),'utf8'),{url:'https://localhost/wallet.html'});
const owner={accountId:'fixture-account',agentId:'fixture-agent',ownerDeviceId:'fixture-device',sessionId:'fixture-session'};
const address=character=>'0x'+character.repeat(40);
const hash=character=>'0x'+character.repeat(64);
const fromSell=process.env.IMORTAL_UI_FIXTURE_FROM_SELL==='1';
const walletNetwork=process.env.IMORTAL_UI_FIXTURE_NETWORK??'base';
const networks={
 base:{chainId:'8453',name:'Base',usdc:'0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',explorer:'https://basescan.org/tx/',feeWei:'207000000000000',fee:'0.000207'},
 eth:{chainId:'1',name:'Ethereum',usdc:'0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',explorer:'https://etherscan.io/tx/',feeWei:'200000000000000',fee:'0.0002'},
 arbitrum:{chainId:'42161',name:'Arbitrum',usdc:'0xaf88d065e77c8cC2239327C5EDb3A432268e5831',explorer:'https://arbiscan.io/tx/',feeWei:'200000000000000',fee:'0.0002'},
 optimism:{chainId:'10',name:'Optimism',usdc:'0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85',explorer:'https://optimistic.etherscan.io/tx/',feeWei:'207000000000000',fee:'0.000207'},
 polygon_pos:{chainId:'137',name:'Polygon',usdc:'0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359',explorer:'https://polygonscan.com/tx/',feeWei:'200000000000000',fee:'0.0002'},
 bsc:{chainId:'56',name:'BNB Chain',explorer:'https://bscscan.com/tx/',feeWei:'200000000000000',fee:'0.0002'},
 avax:{chainId:'43114',name:'Avalanche',explorer:'https://snowtrace.io/tx/',feeWei:'200000000000000',fee:'0.0002'},
 unichain:{chainId:'130',name:'Unichain',explorer:'https://uniscan.xyz/tx/',feeWei:'207000000000000',fee:'0.000207'},
 'world-chain':{chainId:'480',name:'World Chain',explorer:'https://worldscan.org/tx/',feeWei:'207000000000000',fee:'0.000207'},
 soneium:{chainId:'1868',name:'Soneium',explorer:'https://soneium.blockscout.com/tx/',feeWei:'207000000000000',fee:'0.000207'},
 ink:{chainId:'57073',name:'Ink',explorer:'https://explorer.inkonchain.com/tx/',feeWei:'207000000000000',fee:'0.000207'},
 zora:{chainId:'7777777',name:'Zora',explorer:'https://explorer.zora.energy/tx/',feeWei:'207000000000000',fee:'0.000207'},
 linea:{chainId:'59144',name:'Linea',explorer:'https://lineascan.build/tx/',feeWei:'200000000000000',fee:'0.0002'},
 monad:{chainId:'143',name:'Monad',explorer:'https://monadvision.com/tx/',feeWei:'400000000000000',fee:'0.0004'},
 'x-layer':{chainId:'196',name:'X Layer',explorer:'https://www.oklink.com/x-layer/evm/tx/',feeWei:'207000000000000',fee:'0.000207'},
 robinhood:{chainId:'4663',name:'Robinhood Chain',explorer:'https://robinhoodchain.blockscout.com/tx/',feeWei:'200000000000000',fee:'0.0002'},
 celo:{chainId:'42220',name:'Celo',explorer:'https://celoscan.io/tx/',feeWei:'207000000000000',fee:'0.000207'},
 megaeth:{chainId:'4326',name:'MegaETH',explorer:'https://megaeth.blockscout.com/tx/',feeWei:'7000000000000',fee:'0.000007'},
 arc:{chainId:'5042',name:'Arc',explorer:'https://explorer.arc.io/tx/',feeWei:'4200000000000000',fee:'0.0042'},
 elysium:{chainId:'99901',name:'Elysium',explorer:'https://elysium.kinetiq.xyz/explorer/tx/',feeWei:'200000000000000',fee:'0.0002'},
 tempo:{chainId:'4217',name:'Tempo',explorer:'https://explore.tempo.xyz/tx/',feeWei:'120',fee:'0.00012'},
};
assert.ok(Object.hasOwn(networks,walletNetwork),'Unsupported fixture network');
const {chainId,name:network,usdc,explorer,feeWei,fee}=networks[walletNetwork];
const base=walletNetwork==='base',arbitrum=walletNetwork==='arbitrum';
const nitro=arbitrum||walletNetwork==='robinhood'||walletNetwork==='elysium';
const extendedOpStack=['unichain','world-chain','soneium','ink','zora','x-layer','celo','megaeth'].includes(walletNetwork);
const opStack=extendedOpStack||walletNetwork==='optimism';
const polygon=walletNetwork==='polygon_pos',bsc=walletNetwork==='bsc';
const linea=walletNetwork==='linea';
const monad=walletNetwork==='monad';
const celo=walletNetwork==='celo',megaeth=walletNetwork==='megaeth';
const arc=walletNetwork==='arc';
const tempo=walletNetwork==='tempo';
const avalanche=walletNetwork==='avax',explicitSell=fromSell&&!usdc;
const [wallet,fixtureOut,pool,router]=['a','c','d','e'].map(address);
const fixtureIn=tempo?'0x20c000000000000000000000'+'b'.repeat(16):address('b');
const inputSymbol=fromSell?'WETH':arc?'EURC':'USDC',outputSymbol=explicitSell?'USDT':fromSell?'USDC':'WETH';
const feeAsset=tempo?(fromSell?outputSymbol:inputSymbol):
 (({polygon_pos:'POL',bsc:'BNB',avax:'AVAX',monad:'MON','x-layer':'OKB',celo:'CELO',arc:'USDC',elysium:'HYPE'})[walletNetwork]??'ETH');
const inputDecimals=fromSell?18:6,outputDecimals=fromSell?6:18;
const inputDisplay=fromSell?'0.0005':'1.25',outputDisplay=fromSell?'1.25':'0.0005';
const tokenIn=fromSell?fixtureOut:fixtureIn;
const tokenOut=explicitSell?fixtureIn:fromSell?usdc:fixtureOut;
const movement=`${inputDisplay} ${inputSymbol} → ${outputDisplay} ${outputSymbol}`;
const transactionHash=hash('1'),blockHash=hash('2'),blockNumber=arbitrum?28000000:polygon?62000000:celo?40000000:10;
const amountIn=fromSell?500000000000000n:1250000n,amountOut=fromSell?1250000n:500000000000000n,gasUsed=200000n;
const confirmedAt=extendedOpStack?Date.UTC(2026,10,30):polygon?Date.UTC(2024,8,6):2000;
const inclusion={chainId,transactionHash,blockNumber,blockHash,confirmedAt};
const row={id:'fixture-swap',status:'confirmed',type:'swap',direction:'exchange',origin:'manual',mode:'live',venue:'uniswap',
 network,from:wallet,to:wallet,asset:inputSymbol,counterAsset:outputSymbol,tokenContract:tokenIn,counterTokenContract:tokenOut,
 amount:inputDisplay,counterAmount:outputDisplay,amountFormat:'display',reference:transactionHash,createdAt:confirmedAt-1000,updatedAt:confirmedAt,
 chainSettlement:inclusion,fees:[{kind:'network',status:'charged',asset:feeAsset,network,amount:fee,reference:transactionHash}]};
const pending={...row,status:'pending',fees:[]};
delete pending.chainSettlement;
const quantity=value=>'0x'+BigInt(value).toString(16);
const blockQuantity=quantity(blockNumber);
const word=value=>value.toString(16).padStart(64,'0');
const topic=value=>'0x'+value.slice(2).padStart(64,'0');
const transferTopic='0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const swapTopic='0xc42079f94a6350d7e6235f29174924f928cc2ac818eb64fed8004e115fbcca67';
const log=(contract,index,signature,from,to,data)=>({address:contract,logIndex:quantity(index),removed:false,
 blockHash,blockNumber:blockQuantity,transactionHash,topics:[signature,topic(from),topic(to)],data:'0x'+data});
const transaction={chainId:quantity(chainId),hash:transactionHash,blockHash,blockNumber:blockQuantity,from:wallet,to:router,value:'0x0',type:'0x2',
 ...(avalanche||monad?{gas:quantity(400000n)}:{})};
const receipt={blockHash,blockNumber:blockQuantity,transactionHash,from:wallet,to:router,status:'0x1',type:'0x2',
 gasUsed:quantity(gasUsed),effectiveGasPrice:quantity(megaeth?0n:arc?21000000000n:1000000000n),
 ...(base||opStack?{l1Fee:quantity(3000000000000n)}:nitro?{gasUsedForL1:quantity(25000n)}:{}),
 logs:[log(tokenOut,1,transferTopic,pool,wallet,word(amountOut)),log(tokenIn,2,transferTopic,wallet,pool,word(amountIn)),
  log(pool,3,swapTopic,router,wallet,word(amountIn)+word((1n<<256n)-amountOut)+word(1n).repeat(3))]};
if(tempo){
 receipt.feePayer=wallet;
 receipt.feeToken=fixtureIn;
 receipt.logs.push(log(fixtureIn,4,transferTopic,wallet,'0xfeec000000000000000000000000000000000000',word(120n)));
}
const block={hash:blockHash,number:blockQuantity,timestamp:quantity(inclusion.confirmedAt/1000)};
let stage='idle',witnessHash=blockHash,finalizedHeight=blockNumber-1,indexed=row;
const events=[];
let finalityReads=0,witnessReads=0,historyDenials=0;
const rpc=witness=>new UniswapHistoryRpcSource(chainId,{exchange({jsonrpc,id,method,params}){
 assert.equal(stage,'indexed');
 if(witness)witnessReads++;
 let result;
 switch(method){
  case 'eth_chainId':assert.deepEqual(params,[]);result=quantity(chainId);break;
  case 'eth_getTransactionByHash':assert.deepEqual(params,[transactionHash]);result=transaction;break;
  case 'eth_getTransactionReceipt':assert.deepEqual(params,[transactionHash]);result=receipt;break;
  case 'eth_getBlockByNumber':
   assert.equal(params[1],false);
   assert.ok(['finalized',blockQuantity].includes(params[0]));
   if(params[0]==='finalized')finalityReads++;
   result=params[0]==='finalized'?{...block,number:quantity(finalizedHeight)}:{...block,hash:witness?witnessHash:blockHash};
   break;
  default:assert.fail('Unexpected RPC method');
 }
 return {jsonrpc,id,result};
}});
const primary=rpc(false),witness=rpc(true);
function operatorFee(query){
 assert.deepEqual(query,{chainId,blockHash,blockNumber,gasUsed:String(gasUsed)});
 return {...query,operatorFeeWei:'4000000000000'};
}
const evidence=new UniswapV3SwapEvidence(new CorroboratedUniswapV3ReceiptReader(primary,witness),
 {readV3Pool(query){
  assert.deepEqual(query,{chainId,blockHash,blockNumber,pool,router});
  return {...query,token0:{contract:tokenIn,decimals:inputDecimals,symbol:inputSymbol},token1:{contract:tokenOut,decimals:outputDecimals,symbol:outputSymbol}};
 }},
 base?{readBaseOperatorFee:operatorFee}:undefined,
 opStack?{readOpStackOperatorFee:operatorFee}:undefined);
const verifier=new EvmTransferHistoryVerifier(primary,{ownsAddress(caller,query){
 assert.deepEqual({...caller},owner);
 return query.chainId===chainId&&query.address===wallet;
}},undefined,undefined,evidence);
const history=new ProtectedTransactionHistorySource({requireCurrent:()=>true},{readPage(caller,{page}){
 assert.deepEqual({...caller},owner);
 const {accountId,ownerDeviceId,sessionId}=owner;
 return {accountId,ownerDeviceId,sessionId,page,hasMore:false,transactions:stage==='indexed'?[indexed]:stage==='submitted'?[pending]:[]};
}},verifier);

const nativeSetInterval=globalThis.setInterval;
try{
 for(const key of ['window','document','location','localStorage','Event','CustomEvent'])globalThis[key]=key==='window'?window:window[key];
 window.HTMLDialogElement.prototype.showModal=function(){this.open=true;};
 window.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new Event('close'));};
 globalThis.fetch=()=>assert.fail('No network is used by this diagnostic');
 let listener;
 let transportFailure;
 globalThis.chrome=window.chrome={webview:{addEventListener:(_,callback)=>{listener=callback;},postMessage:message=>{
  void (async()=>{
   const {channel,id,method,payload}=message;
   let result;
   switch(method){
    case 'enroll':
     assert.deepEqual(payload,{});
     result={ownerDeviceId:owner.ownerDeviceId,deviceAuthenticated:true,paperReady:false,
      liveEnrollmentReady:false,liveAuthorized:false,expiresAt:Date.now()+60000};
     break;
    case 'chat-transaction-prepare':
     assert.equal(stage,'quoted');
     assert.deepEqual(payload,{intent:{action:'swap',network,asset:tokenIn,amount:inputDisplay,outputAsset:tokenOut,exchangeId:'uniswap'}});
     events.push('fixture-simulation');stage='reviewed';
     result={requestId:'fixture-review',summary:`Fixture simulation: ${movement} on ${network}. Gas: ${fee} ${feeAsset}.`,requiresFreshBiometric:true,submitted:false,expiresAt:Date.now()+60000};
     break;
    case 'chat-transaction-execute':
     assert.equal(stage,'reviewed');
     assert.deepEqual(payload,{requestId:'fixture-review'});
     events.push('fixture-approval-and-submit');stage='submitted';
     result={submitted:true,status:'pending',reference:transactionHash};
     break;
    case 'transaction-history':{
     const transactions=stage==='indexed'?[indexed]:[pending];
     try{
      const verified=await history.readVerified(owner,payload);
      result={transactions,hasMore:false,synchronization:'verified-source',verifiedSettlementIds:verifiedSettlementIds(verified.transactions,transactions)};
     }catch(error){
      assert.equal(stage,'indexed');
      assert.ok(finalizedHeight<blockNumber||witnessHash!==blockHash);
      assert.equal(error.message,'VERIFIED_TRANSACTION_SOURCE_REQUIRED');
      historyDenials++;
      result={transactions,hasMore:false,synchronization:'unavailable',verifiedSettlementIds:[]};
     }
     break;
    }
    default:assert.fail('Unexpected native request');
   }
   listener({data:{channel,id,ok:true,result}});
  })().catch(error=>{
   transportFailure=error;
   listener({data:{channel:message.channel,id:message.id,ok:false,error:'EXCHANGE_CONNECTION_FAILED'}});
  });
 }}};
 const token={name:inputSymbol,symbol:inputSymbol,network:walletNetwork,address:tokenIn,decimals:inputDecimals,source:'configured'};
 const output={name:outputSymbol,symbol:outputSymbol,network:walletNetwork,address:tokenOut,decimals:outputDecimals,source:'configured'};
 let selection=fromSell?null:{action:'swap',network:walletNetwork,exchangeId:'uniswap',amount:inputDisplay,token,
  output};
 async function quote(path,input){
  assert.equal(stage,'idle');
  assert.equal(path,'/auth/web/wallet/quote');
  assert.deepEqual(input,{chainId:Number(chainId),tokenIn,tokenOut,amount:String(amountIn),swapper:wallet,slippageBps:50});
  events.push('fixture-quote');stage='quoted';
  return {chainId:Number(chainId),tokenIn,tokenOut,amountIn:String(amountIn),amountOut:String(amountOut),routing:'CLASSIC',
   indicativeOnly:true,executionAuthorized:false,swapGasFeeBaseUnits:feeWei};
 }
 const $=id=>document.getElementById(id);
 if(explicitSell){
  for(const key of ['history','NodeFilter','MutationObserver','Option'])globalThis[key]=window[key];
  window.matchMedia=()=>({matches:false,addEventListener(){}});
  globalThis.matchMedia=window.matchMedia;
  window.HTMLElement.prototype.scrollIntoView=function(){};
  window.scrollTo=()=>{};
  globalThis.setInterval=()=>0;
  const respond=data=>({ok:true,json:async()=>data});
  globalThis.fetch=async(path,options)=>{
   try{
    if(path==='/auth/web/csrf')return respond({token:'fixture-csrf'});
    if(path==='/auth/web/wallet')return respond({network:walletNetwork,address:wallet,deviceEnrollmentVerified:true,canReceive:true,message:'Fixture wallet'});
    if(path==='/auth/web/wallet/quote')return respond(await quote(path,JSON.parse(options.body)));
    if(path==='/market/networks')return respond([{id:'eth',name:'Ethereum'},{id:walletNetwork,name:network}]);
    if(path.startsWith('/market/'))return {ok:false,status:404,json:async()=>({})};
    assert.fail('Unexpected wallet request');
   }catch(error){transportFailure=error;throw error;}
  };
  await import(new URL('wallet.js',web));
 }else{
  const {bindRouteQuote}=await import(new URL('wallet-route-quote.mjs',web));
  const {bindWalletExecution}=await import(new URL('wallet-execution-ui.js',web));
  await import(new URL('wallet-transactions.js',web));
  bindRouteQuote({getSelection:()=>selection,request:quote});
  bindWalletExecution({getAction:()=>fromSell?'sell':'swap',getSwap:()=>selection,getSend:()=>null});
 }
 if(fromSell&&!explicitSell){
  const {bindWalletSell}=await import(new URL('wallet-sell.mjs',web));
  bindWalletSell({getToken:()=>token,getAmount:()=>inputDisplay,openSwap:sale=>{
   assert.equal(sale.exchangeId,'uniswap');
   assert.equal(sale.output.address,tokenOut);
   assert.equal(sale.output.symbol,'USDC');
   selection={...sale,action:'swap',network:walletNetwork};
  }});
  window.dispatchEvent(new CustomEvent('imortal-transaction-open',{detail:{action:'sell'}}));
  assert.equal($('sell-methods').hidden,false);
  $('sell-crypto-continue').click();
  assert.ok(selection,'Sell did not select a same-chain swap');
 }
 const settle=async predicate=>{
  for(let i=0;i<200&&!predicate();i++){
   if(transportFailure)throw transportFailure;
   await new Promise(resolve=>setTimeout(resolve,5));
  }
  if(transportFailure)throw transportFailure;
  assert.ok(predicate(),`UI state did not settle at ${stage}: ${$('swap-provider-status').textContent} ${$('quote-status').textContent} ${$('transactions-status').textContent}`);
 };
 if(explicitSell){
  await settle(()=>$('wallet-status').textContent==='Fixture wallet'&&[...$('swap-network').options].some(item=>item.value===walletNetwork));
  window.dispatchEvent(new CustomEvent('imortal-market-token-action',{detail:{action:'sell',token}}));
  $('transaction-amount').value=inputDisplay;
  $('sell-other-continue').click();
  assert.ok($('search-dialog').open);
  assert.equal($('buy-token').selectedIndex,-1);
  $('swap-provider-quote').click();
  $('swap-prepare').click();
  assert.deepEqual(events,[]);
  assert.equal($('wallet-execution-review').open,false);
  const pick=chosen=>window.dispatchEvent(new CustomEvent('imortal-token-picked',{detail:{target:'swap-out',token:chosen}}));
  pick({...output,network:'eth'});
  pick(token);
  assert.equal($('buy-token').selectedIndex,-1);
  assert.deepEqual(events,[]);
  $('search-dialog').close();
  pick(output);
 }else{
  window.dispatchEvent(new CustomEvent('imortal-account-loaded',{detail:{network:walletNetwork,address:wallet,deviceEnrollmentVerified:true,canReceive:true}}));
 }
 $('swap-provider-quote').click();
 await settle(()=>$('buy-amount').dataset.routeQuote==='true');
 assert.equal($('buy-amount').value,fromSell?'1.250000':'0.000500000000000000');
 assert.ok($('swap-provider-status').textContent.includes(BigInt(feeWei).toLocaleString('en-US')));
 assert.deepEqual(events,['fixture-quote']);

 $('swap-prepare').click();
 const review=$('wallet-execution-review');
 await settle(()=>review.open);
 assert.ok(review.textContent.includes('Fixture simulation: '+movement));
 assert.deepEqual(events,['fixture-quote','fixture-simulation']);
 review.querySelector('.primary').click();
 await settle(()=>review.textContent.includes('Submitted for blockchain verification')&&!$('transactions-refresh').disabled);
 assert.deepEqual(events,['fixture-quote','fixture-simulation','fixture-approval-and-submit']);
 assert.equal($('transaction-history').children.length,0);

 stage='indexed';
 $('transactions-refresh').click();
 await settle(()=>!$('transactions-refresh').disabled);
 assert.ok(finalityReads>0);
 assert.equal(historyDenials,1);
 assert.equal($('transaction-history').children.length,0);

 finalizedHeight=blockNumber;
 if(nitro||opStack||polygon||bsc||avalanche||linea||monad||arc||tempo){
  const incorrectFee=polygon||bsc||avalanche||celo||arc||tempo?{asset:'ETH'}:{amount:nitro?'0.000225':monad?'0.0002':megaeth?'0.000003':'0.000203'};
  indexed={...row,fees:[{...row.fees[0],...incorrectFee}]};
  $('transactions-refresh').click();
  await settle(()=>!$('transactions-refresh').disabled);
  assert.equal($('transaction-history').children.length,0);
  assert.equal(historyDenials,1);
  indexed=row;
 }
 if(avalanche){
  transaction.gas=quantity(400001n);
  $('transactions-refresh').click();
  await settle(()=>!$('transactions-refresh').disabled);
  assert.equal($('transaction-history').children.length,0);
  assert.equal(historyDenials,1);
  transaction.gas=quantity(400000n);
 }
 $('transactions-refresh').click();
 await settle(()=>$('transaction-history').children.length===1);
 assert.ok(finalityReads>=4&&witnessReads>0);
 $('transaction-history').firstElementChild.click();
 const content=$('transaction-receipt-content');
 assert.ok(content.textContent.includes(movement));
 assert.ok(content.textContent.includes(fee+' '+feeAsset));
 assert.ok(content.textContent.includes(blockHash));
 assert.equal(content.querySelector('a').href,explorer+transactionHash);

 witnessHash=hash('3');
 $('transactions-refresh').click();
 await settle(()=>!$('transactions-refresh').disabled);
 assert.equal(historyDenials,2);
 assert.equal($('transaction-history').children.length,0);
 assert.equal($('transaction-receipt-dialog').open,false);
 assert.equal(content.querySelector('a'),null);
 console.log(`Manual ${network} ${fromSell?'Sell via swap':'swap'} UI passed quote, simulated review, synthetic submission, verified receipt and canonical disagreement checks.`);
}finally{
 window.dispatchEvent(new window.Event('pagehide'));
 window.close();
 globalThis.setInterval=nativeSetInterval;
}
