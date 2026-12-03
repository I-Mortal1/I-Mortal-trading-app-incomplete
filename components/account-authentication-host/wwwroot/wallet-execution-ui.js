import {createWalletExecution,walletIntent,verifiedReceiveAddress} from './wallet-execution.mjs';
import {nativeTradingRequest,hasNativeTradingTransport} from './native-trading-bridge.mjs?v=key-isolation-20261015';
import {previewMode,walletRequest} from './wallet-api.mjs';
import {createPriceReader} from './wallet-estimates.mjs';
export function bindWalletExecution({getSend,getSwap,getAction}){
 const $=id=>document.getElementById(id);
 const demoBase=previewMode&&new URLSearchParams(location.search).get('demoWallet')==='base';
 const demoGasFee=100_000_000_000_000n;
 const demoSlippageBps=50n;
 const unit=10n**18n;
 const demoBalances={ETH:2n*unit,WETH:unit/5n,USDC:500n*unit};
 const demoQuantum={ETH:1n,WETH:1n,USDC:10n**12n};
 const demoPrice=demoBase?createPriceReader():null;
 let demoPlan=null,demoRevision=0;
 const demoUnits=wei=>`${wei/unit}.${(wei%unit).toString().padStart(18,'0').replace(/0+$/,'')||'0'}`;
 const demoEth=wei=>`${demoUnits(wei)} ETH`;
 const review=document.createElement('dialog');review.id='wallet-execution-review';review.setAttribute('aria-label','Review transaction');
 const heading=document.createElement('h2');heading.textContent='Review transaction';
 const summary=document.createElement('p');summary.style.whiteSpace='pre-wrap';
 const approve=document.createElement('button');approve.type='button';approve.className='primary';approve.textContent='Verify Face ID / device biometric';
 const cancel=document.createElement('button');cancel.type='button';cancel.textContent='Cancel';
 const status=document.createElement('p');status.setAttribute('role','status');
 review.append(heading,summary,approve,cancel,status);document.body.append(review);
 const flow=createWalletExecution({request:nativeTradingRequest});
 let inFlight=false,accountRevision=0,receiveRevision=0,receiveAddress=null,receiveRequest=null;
 const swap=$('swap-prepare'),send=$('transaction-prepare');
 const receiveField=$('buy-amount').closest('.swap-field');
 const gas=document.createElement('p');gas.id='swap-network-fee';
 receiveField.append(gas);
 if(demoBase){
  swap.textContent='Review simulated swap';send.textContent='Review simulated send';approve.textContent='Run simulation';
  gas.id='demo-swap-gas';
  gas.textContent=`Estimated gas (modeled): ${demoEth(demoGasFee)} from this demo wallet.`;
 }else{
  gas.textContent='Network fee unavailable for indicative quotes. Check fees in the protected transaction review.';
 }
 const receive=$('receive-address');receive.replaceChildren();const qr=document.createElement('div'),address=document.createElement('p'),copy=document.createElement('button');copy.type='button';copy.textContent='Copy address';copy.hidden=true;receive.append(qr,address,copy);
 function invalidate(){flow.invalidate();demoPlan=null;demoRevision++;approve.disabled=true;if(review.open&&!inFlight)review.close();}
 function availability(){swap.disabled=inFlight;send.disabled=inFlight;send.hidden=getAction()!=='send';}
 async function prepare(kind){
  if(inFlight)return;const notice=$(kind==='swap'?'quote-status':'transaction-notice');
  if(demoBase){
   invalidate();
   const revision=demoRevision;
   try{
    const selection=kind==='swap'?getSwap():getSend();
    if(String(selection.network).toLowerCase()!=='base')throw Error('Select Base for this demo.');
    if(kind==='send'&&!/^0x[0-9a-fA-F]{40}$/.test(selection.recipient))throw Error('Use a Base address.');
    walletIntent(selection);
    const input=selection.token.symbol,output=selection.output?.symbol;
    if(!Object.hasOwn(demoBalances,input)||(kind==='swap'&&(!Object.hasOwn(demoBalances,output)||input===output)))throw Error('Choose a supported demo asset.');
    const [whole,fraction='']=String(selection.amount).split('.');
    if(fraction.length>18)throw Error('Invalid Base amount.');
    const amount=BigInt(whole+fraction.padEnd(18,'0'));
    if(amount%demoQuantum[input]!==0n)throw Error('Invalid token precision.');
    if(demoBalances[input]<amount||demoBalances.ETH<demoGasFee+(input==='ETH'?amount:0n)){
     notice.textContent='Insufficient demo balance for the amount and modeled gas.';return;
    }
    let received=0n,expiresAt=Infinity;
    if(kind==='swap'){
     notice.textContent='Checking fresh market prices for the simulated swap…';
     try{
      const [from,to]=await Promise.all([demoPrice(selection.token),demoPrice(selection.output)]);
      if(revision!==demoRevision)return;
      const numerator=BigInt(Math.round(from.value*1e8)),denominator=BigInt(Math.round(to.value*1e8));
      received=amount*numerator/denominator/demoQuantum[output]*demoQuantum[output];
      expiresAt=Math.min(Date.parse(from.observedAt),Date.parse(to.observedAt))+90_000;
      if(received<=0n||expiresAt<=Date.now())throw Error('Invalid market estimate.');
     }catch{if(revision===demoRevision)notice.textContent='Fresh market prices are unavailable. The swap simulation cannot run.';return;}
     $('buy-amount').value=demoUnits(received);
    }
    const action=kind==='send'?'send':getAction()==='sell'?'sell':'swap';
    heading.textContent=`Review simulated ${action}`;
    summary.textContent=kind==='send'?`${selection.amount} ${input} on Base to ${selection.recipient}`:`${selection.amount} ${input} → ${demoUnits(received)} ${output} on Base (indicative market estimate)`;
    if(kind==='swap'){
     const quantum=demoQuantum[output];
     const minimum=received*(10_000n-demoSlippageBps)/(10_000n*quantum)*quantum;
     summary.textContent+=`\nModeled minimum received at 0.5% slippage: ${demoUnits(minimum)} ${output}`;
    }
    status.textContent=`Modeled gas: ${demoEth(demoGasFee)}. Fee payer: the same Demo Base wallet. Available native balance: ${demoEth(demoBalances.ETH)}.`;
    demoPlan={input,output,amount,received,expiresAt};
    approve.disabled=false;
    review.showModal();
   }catch{notice.textContent='Select Base and enter a valid amount, asset, and destination or swap pair.';}
   return;
  }
  if(previewMode||!hasNativeTradingTransport()){notice.textContent='Live transactions require a verified native wallet and an authorized signing connection. No transaction was sent.';return;}
  const account=accountRevision;
  inFlight=true;availability();notice.textContent='Preparing exact transaction, fees and simulation…';
  try{
   const result=await flow.prepare(walletIntent(kind==='swap'?getSwap():getSend()));
   if(account!==accountRevision)return;
   summary.textContent=result.summary;status.textContent='Review the destination, network, amounts, fees and approvals. Your registered device will request fresh biometric verification (Face ID on supported Apple devices) for this action before submission. Signing follows your wallet’s configured custody policy.';approve.disabled=false;review.showModal();
  }catch{if(account===accountRevision)notice.textContent='A verified live transaction review is unavailable or the selection changed. No transaction was submitted.';}finally{inFlight=false;availability();}
 }
 swap.addEventListener('click',()=>prepare('swap'));send.addEventListener('click',()=>prepare('send'));
 cancel.addEventListener('click',()=>review.close());review.addEventListener('close',()=>{flow.invalidate();demoPlan=null;demoRevision++;approve.disabled=true;});
 approve.addEventListener('click',async()=>{if(inFlight||approve.disabled)return;
  if(demoBase){
   approve.disabled=true;
   const plan=demoPlan;demoPlan=null;
   if(!plan||plan.expiresAt<=Date.now()){status.textContent='The simulation review expired. Run a new review.';return;}
   demoBalances[plan.input]-=plan.amount;
   demoBalances.ETH-=demoGasFee;
   if(plan.received>0n)demoBalances[plan.output]+=plan.received;
   status.textContent=`Simulation complete. Modeled gas deducted: ${demoEth(demoGasFee)}. Demo balances: ${Object.entries(demoBalances).map(([symbol,value])=>`${demoUnits(value)} ${symbol}`).join(', ')}.`;
   return;
  }
  const account=accountRevision;
  inFlight=true;availability();approve.disabled=true;cancel.disabled=true;status.textContent='Waiting for device verification and transaction submission…';
  try{
   const result=await flow.execute();
   if(account!==accountRevision)return;
   status.textContent=`Submitted for blockchain verification. Reference: ${result.reference}`;window.dispatchEvent(new Event('imortal-transactions-open'));
  }catch{if(account===accountRevision)status.textContent='Submission could not be confirmed. Wait for reconciliation before trying again.';}
  finally{inFlight=false;cancel.disabled=false;availability();}
 });
 review.addEventListener('cancel',event=>{if(inFlight)event.preventDefault();});
 function retireReceive(){
  receiveRevision++;receiveAddress=null;
  receiveRequest?.abort();receiveRequest=null;
 }
 async function refreshReceive(){
  invalidate();availability();retireReceive();const current=receiveRevision;
  qr.replaceChildren();copy.hidden=true;address.textContent='Checking verified receiving address…';
  if(getAction()!=='receive')return;
  if(previewMode){
   address.textContent=demoBase?'The simulated Base wallet cannot accept deposits.':'Receiving address unavailable in the demo.';
   return;
  }
  const network=$('transaction-network').value;
  const controller=new AbortController();receiveRequest=controller;
  try{const wallet=await walletRequest('/auth/web/wallet',{network},{signal:controller.signal});if(current!==receiveRevision||getAction()!=='receive'||network!==$('transaction-network').value)return;
   receiveAddress=verifiedReceiveAddress(wallet,network);
   if(!receiveAddress){address.textContent='No verified receiving address is provisioned for this network.';return;}
   address.textContent=receiveAddress;copy.hidden=false;
   if(typeof window.qrcode==='function'){
    const code=window.qrcode(0,'M');code.addData(receiveAddress);code.make();
    const canvas=document.createElement('canvas'),count=code.getModuleCount(),scale=5,quiet=4;canvas.width=canvas.height=(count+quiet*2)*scale;
    canvas.setAttribute('role','img');canvas.setAttribute('aria-label','Your verified receiving address QR');
    const context=canvas.getContext('2d');if(context){context.fillStyle='#fff';context.fillRect(0,0,canvas.width,canvas.height);context.fillStyle='#000';for(let row=0;row<count;row++)for(let col=0;col<count;col++)if(code.isDark(row,col))context.fillRect((col+quiet)*scale,(row+quiet)*scale,scale,scale);qr.append(canvas);}
   }
  }catch{if(current===receiveRevision)address.textContent='The receiving address could not be verified. No deposit address is available.';}
  finally{if(receiveRequest===controller)receiveRequest=null;}
 }
 copy.addEventListener('click',async()=>{
  if(!receiveAddress)return;
  const current=receiveRevision,selected=receiveAddress;
  try{await navigator.clipboard.writeText(selected);}
  catch{if(current===receiveRevision&&selected===receiveAddress)address.textContent=selected+' — select this address to copy manually.';}
 });
 for(const root of [$('swap-dialog'),$('transaction-dialog')]){root.addEventListener('input',invalidate);root.addEventListener('change',()=>{invalidate();if(getAction()==='receive')void refreshReceive();else retireReceive();});root.addEventListener('close',()=>{retireReceive();invalidate();});}
 window.addEventListener('imortal-transaction-open',()=>queueMicrotask(refreshReceive));
 for(const event of ['imortal-token-picked','imortal-market-token-action'])window.addEventListener(event,()=>queueMicrotask(()=>{invalidate();if(getAction()==='receive')void refreshReceive();}));
 for(const event of ['imortal-account-loaded','imortal-account-access-lost','imortal-session-ended','pagehide'])window.addEventListener(event,()=>{
  accountRevision++;retireReceive();qr.replaceChildren();
  address.textContent='Receiving address requires fresh account verification.';copy.hidden=true;
  summary.textContent='';status.textContent='Account context changed. Prepare a fresh review.';
  $('quote-status').textContent='';$('transaction-notice').textContent='';
  invalidate();if(review.open)review.close();
 });
 availability();
}
