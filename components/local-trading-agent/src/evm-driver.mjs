import {Interface,keccak256,toUtf8Bytes} from 'ethers';
import {encodeUniswapV3ExactInput} from './uniswap-router-calldata.mjs';
import {digest} from './I_Mortal-public-canonical.mjs';
import {requireAcceptedTreasuryJitSigning} from './treasury-jit-signing.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {readCanonicalSwapBalance,requireCurrentSwapBlock,snapshotWireRecord,wireQuantity} from './I_Mortal-evm-history-wire.mjs';
import {UniswapSignedFinalityVerifier} from './I_Mortal-uniswap-signed-finality-verifier.mjs';
import {randomUUID} from 'node:crypto';
import {types} from 'node:util';
const equal=(a,b)=>typeof a==='string'&&typeof b==='string'&&a.toLowerCase()===b.toLowerCase();
const bindingRequired='EVM_DEVICE_WALLET_BINDING_REQUIRED';
const isSignedFinalityVerifier=UniswapSignedFinalityVerifier.isVerifier;
function readBlockAnchor(block){
 if(!block||typeof block!=='object'||types.isProxy(block)||
    ![Object.prototype,null].includes(Object.getPrototypeOf(block)))return null;
 const hash=Object.getOwnPropertyDescriptor(block,'hash')?.value;
 const number=Object.getOwnPropertyDescriptor(block,'number')?.value;
 if(typeof hash!=='string'||hash.length!==66||!/^0x[\da-f]{64}$/i.test(hash)||/^0x0{64}$/i.test(hash)||
    typeof number!=='string'||/^0x(?:0|[1-9a-f][0-9a-f]{0,15})$/i.exec(number)?.[0]!==number)return null;
 const atBlock=Object.freeze({blockHash:hash.toLowerCase(),requireCanonical:true});
 return Object.freeze({number:number.toLowerCase(),atBlock});
}
// Configuration is read from the encrypted device binding after native review.
// The native wallet must independently enforce its on-chain delegation policy.
export class ScopedEvmDriver {
 #c;#provider;#wallet;#finalityVerifier;#clock;#prepared=new Map();#closed=false;
 constructor({configuration,provider,nativeWallet,finalityVerifier=null,clock=()=>Math.floor(Date.now()/1000)}){
  if(!nativeWallet?.verifyDelegation)throw new Error('NATIVE_WALLET_DRIVER_REQUIRED');
  this.#c=Object.freeze(structuredClone(configuration));this.#provider=provider;
  this.#wallet=nativeWallet;this.#finalityVerifier=finalityVerifier;this.#clock=clock;
 }
 async verifyBinding(binding){return this.#verifyBinding(binding);}
 async verifyUniswapQuoteBinding(binding,provider){
  try{
   return this.#c.exchangeId==='uniswap'&&provider===this.#provider&&await this.#verifyBinding(binding);
  }catch{return false;}
 }
 async openUniswapQuoteBinding(binding,provider,request){
  try{
   if(this.#closed||this.#c.exchangeId!=='uniswap'||provider!==this.#provider)return null;
   const {to,data}=snapshotWireRecord(request,['to','data']);
   const chainId=Number(this.#c.chainId);
   if(!Number.isSafeInteger(chainId)||chainId<=0||!equal(to,this.#c.quoter)||
      typeof data!=='string'||data.length!==330||!/^0x[0-9a-f]{328}$/i.test(data))return null;
   const context=Object.freeze({chainId,operationId:randomUUID(),requestDigest:digest({to,data})});
   const ports=this.#bindingPorts(context);
   if(!await this.#verifyBinding(binding,ports)||!ports.current())return null;
   const {anchor,rpc,current}=ports;
   let completing=false;
   const confirmBlock=async()=>{
    try{
     if(completing||!current())return false;
     completing=true;
     const observed=readBlockAnchor(await rpc.invoke('send','eth_getBlockByNumber',[anchor.number,false]));
     if(!current()||observed?.number!==anchor.number||observed.atBlock.blockHash!==anchor.atBlock.blockHash)return false;
     const chainId=wireQuantity(await rpc.invoke('send','eth_chainId',[])).toString();
     return current()&&chainId===String(this.#c.chainId)&&await ports.verifyFinality(anchor,'after')&&
      await ports.confirmFinality();
    }catch{return false;}
   };
   return Object.freeze({current,atBlock:anchor.atBlock,confirmBlock});
  }catch{return null;}
 }
 #bindingPorts(context){
  const methods=context?['send']:['getNetwork','getCode'];
  const rpc=pinGateway(this.#provider,methods,bindingRequired);
  const wallet=pinGateway(this.#wallet,['verifyDelegation'],bindingRequired);
  const verifier=this.#finalityVerifier;
  if(context&&(verifier===this.#provider||verifier===this.#wallet||!isSignedFinalityVerifier(verifier)))
   throw Error(bindingRequired);
  // The host must enroll and authenticate this verifier independently.
  const finality=context?pinGateway(verifier,['verifyFinalizedBlock','areFinalityChecksCurrent'],bindingRequired):null;
  const verifiedRequests=[];
  const current=()=>{
   if(this.#closed)return false;
   rpc.current();
   wallet.current();
   finality?.current();
   return true;
  };
  const verifyFinality=async(anchor,phase)=>{
   if(!current())return false;
   const request=Object.freeze({protocol:'imortal-uniswap-v3-quote-finality-v1',...context,phase,
    blockNumber:anchor.number,blockHash:anchor.atBlock.blockHash});
   const verified=await finality.invoke('verifyFinalizedBlock',request);
   if(!current()||verified!==true)return false;
   verifiedRequests.push(request);
   return true;
  };
  const confirmFinality=async()=>current()&&
   await finality.invoke('areFinalityChecksCurrent',...verifiedRequests)===true&&current();
  return {rpc,wallet,current,quote:!!context,verifyFinality,confirmFinality,anchor:null};
 }
 async #verifyBinding(binding,ports){try{const c=this.#c;if(this.#closed||!equal(binding.wallet,c.wallet)||String(binding.chainId)!==String(c.chainId))return false;
  // EraVM bindings require a separately qualified code identity verifier.
  if(String(c.chainId)==='324')return false;
  const deployments=[[c.wallet,c.walletCodeHash],[c.router,c.routerCodeHash]];
  if(c.exchangeId==='uniswap'){
   const expected=c.routerVersion;
   const observed=binding.routerVersion;
   if(observed!==expected||!['2.0','2.1.1','2.1.2'].includes(expected))return false;
   if(!equal(binding.router,c.router)||!equal(binding.routerCodeHash,c.routerCodeHash))return false;
   if(!equal(binding.tokenIn,c.tokenIn)||!equal(binding.tokenOut,c.tokenOut)||binding.fee!==c.fee)return false;
   if(typeof c.quoter!=='string'||c.quoter.length!==42||!/^0x[\da-f]{40}$/i.test(c.quoter)||
      !equal(binding.quoter,c.quoter)||!equal(binding.quoterCodeHash,c.quoterCodeHash))return false;
   deployments.push([c.quoter,c.quoterCodeHash]);
  }
  if(deployments.some(([,hash])=>typeof hash!=='string'||!/^0x[\da-f]{64}$/i.test(hash)))return false;
  const active=ports??this.#bindingPorts();
  const {rpc,wallet,current,quote}=active;
  const chainId=quote?wireQuantity(await rpc.invoke('send','eth_chainId',[])).toString():
   String((await rpc.invoke('getNetwork')).chainId);
  if(!current()||chainId!==String(c.chainId))return false;
  if(quote){
   const head=await rpc.invoke('send','eth_getBlockByNumber',['finalized',false]);
   if(!current())return false;
   active.anchor=readBlockAnchor(head);
   if(!active.anchor||!await active.verifyFinality(active.anchor,'before'))return false;
  }
  for(const[address,hash]of deployments){
   const code=quote?await rpc.invoke('send','eth_getCode',[address,active.anchor.atBlock]):
    await rpc.invoke('getCode',address);
   if(!current()||typeof code!=='string'||code==='0x'||!equal(keccak256(code),hash))return false;
  }
  const delegated=await wallet.invoke('verifyDelegation',c);
  return current()&&delegated===true;
 }catch{return false;}}
 async verifyTradingPermissions(){return this.verifyBinding(this.#c);}
 get gasAuthorization(){return this.#wallet.gasAuthorization;}
 async verifyWalletGasPlan(scope,reservation){
  try{return reservation?.protocol==='imortal-wallet-gas-reserved-v1'&&reservation.feeMarkupUnits==='0'&&scope.payer==='user-wallet'&&scope.feeMarkupUnits==='0'&&
   scope.wallet===this.#c.wallet&&scope.venue===this.#c.exchangeId&&scope.network===String(this.#c.chainId)&&
   await this.validateSwapBundle(scope.plan,scope.authorization)===true&&BigInt(reservation.maximumNetworkFeeUnits)>=BigInt(scope.plan.maximumFeeWei)&&typeof this.#wallet.verifyWalletGasPlan==='function'&&
   await this.#wallet.verifyWalletGasPlan(structuredClone(scope),structuredClone(reservation))===true;}catch{return false;}
 }
 async validateSwap(plan,authorized){try{
  const c=this.#c;if(plan.exchangeId!==c.exchangeId||String(plan.chainId)!==String(c.chainId)||!equal(plan.wallet,c.wallet)||!equal(plan.to,c.router)||!equal(plan.tokenIn,c.tokenIn)||!equal(plan.tokenOut,c.tokenOut)||plan.value!=='0'||!/^[1-9]\d{0,77}$/.test(plan.amountIn)||!/^[1-9]\d{0,77}$/.test(plan.minimumOut)||!Number.isSafeInteger(plan.deadline)||plan.deadline<=this.#clock()||plan.deadline>this.#clock()+300)return false;
  const amount=BigInt(plan.amountIn),minimum=BigInt(plan.minimumOut);let decoded;
  if(c.exchangeId==='uniswap'){
   if(!equal(plan.data,encodeUniswapV3ExactInput(c,amount,minimum,plan.deadline)))return false;
  }else if(c.exchangeId==='pancakeswap'){
   decoded=new Interface(['function swapExactTokensForTokens(uint256,uint256,address[],address,uint256) returns (uint256[])']).decodeFunctionData('swapExactTokensForTokens',plan.data);
   if(decoded[0]!==amount||decoded[1]!==minimum||decoded[2].length!==2||!equal(decoded[2][0],c.tokenIn)||!equal(decoded[2][1],c.tokenOut)||!equal(decoded[3],c.wallet)||decoded[4]!==BigInt(plan.deadline))return false;
  }else if(c.exchangeId==='aerodrome'){
   decoded=new Interface(['function swapExactTokensForTokens(uint256,uint256,(address from,address to,bool stable,address factory)[],address,uint256) returns (uint256[])']).decodeFunctionData('swapExactTokensForTokens',plan.data);const route=decoded[2][0];
   if(decoded[0]!==amount||decoded[1]!==minimum||decoded[2].length!==1||!equal(route.from,c.tokenIn)||!equal(route.to,c.tokenOut)||route.stable!==(c.stable===true)||!equal(route.factory,c.factory)||!equal(decoded[3],c.wallet)||decoded[4]!==BigInt(plan.deadline))return false;
  }else if(c.exchangeId==='curve'){
   decoded=new Interface(['function exchange(int128,int128,uint256,uint256,address) returns (uint256)']).decodeFunctionData('exchange',plan.data);
   if(decoded[0]!==BigInt(c.indexIn)||decoded[1]!==BigInt(c.indexOut)||decoded[2]!==amount||decoded[3]!==minimum||!equal(decoded[4],c.wallet))return false;
  }else return false;
  if(authorized){const{grant,intent}=authorized;if(!grant||!intent||grant.exchangeId!==plan.exchangeId||!equal(grant.wallet,plan.wallet)||String(grant.chainId)!==String(plan.chainId)||!equal(grant.tokenIn,plan.tokenIn)||!equal(grant.tokenOut,plan.tokenOut)||intent.amountIn!==plan.amountIn||intent.deadline!==plan.deadline||!Number.isInteger(intent.slippageBps)||intent.slippageBps>grant.maxSlippageBps||BigInt(plan.amountIn)>BigInt(grant.maxInputUnits))return false;}
  return await this.verifyBinding(c);
 }catch{return false;}}
 async prepareSwapBundle(plan,authorization){
  // I_Mortal no prepared trading effects before protected threshold/JIT acceptance.
  requireAcceptedTreasuryJitSigning();
  const {prepareEvmSwap}=await import('./swap-preflight.mjs');
  const {prepareSessionSwap}=await import('./session-swap-preflight.mjs');
  const pinned=structuredClone(plan),auth=structuredClone(authorization);
  if(this.#prepared.size>=1000||!auth||!await this.validateSwap(pinned,auth)||typeof this.#wallet.executePreparedDelegatedSwap!=='function')throw Error('NATIVE_PREPARED_SWAP_EXECUTOR_REQUIRED');
  const bundle=this.#c.sessionBinding!==undefined||this.#c.sessionDeployment!==undefined
   ?await prepareSessionSwap({plan:pinned,configuration:this.#c,provider:this.#provider,nativeWallet:this.#wallet,clock:this.#clock})
   :await prepareEvmSwap({adapter:{probe:async()=>{if(!await this.verifyBinding(this.#c))throw Error('EVM_DEVICE_WALLET_BINDING_REQUIRED');},buildSwap:async()=>pinned},configuration:this.#c,provider:this.#provider,nativeWallet:this.#wallet,intent:auth.intent,clock:this.#clock});
  if(this.#closed||this.#prepared.has(digest(bundle)))throw Error('PREPARED_SWAP_BUNDLE_REQUIRED');
  this.#prepared.set(digest(bundle),{authorization:digest(auth),stage:'prepared'});
  return structuredClone(bundle);
 }
 async validateSwapBundle(bundle,authorization){try{
  const record=this.#prepared.get(digest(bundle));
  if(!record||record.stage!=='prepared'||record.authorization!==digest(authorization)||!await this.validateSwap(bundle.plan,authorization)||bundle.readyForDeviceReview!==true||bundle.submitted!==false)return false;
  const content={plan:bundle.plan,approvals:bundle.approvals};
  if(this.#c.sessionBinding!==undefined||this.#c.sessionDeployment!==undefined){
   if(!bundle.sessionExecution||bundle.approvals.length!==0)return false;
   const {inspectConfiguredSession}=await import('./session-swap-preflight.mjs');
   const inspected=await inspectConfiguredSession({plan:bundle.plan,configuration:this.#c,provider:this.#provider,clock:this.#clock});
   if(digest(inspected.call)!==digest(bundle.sessionExecution.call)||!equal(bundle.sessionExecution.gateway,this.#c.sessionDeployment.gateway))return false;
   content.sessionExecution=bundle.sessionExecution;
  }else if(bundle.sessionExecution!==undefined)return false;
  if(bundle.bundleHash!==keccak256(toUtf8Bytes(JSON.stringify(content))))return false;
  if(this.#c.exchangeId==='uniswap'){
   const rpc=pinGateway(this.#provider,['send'],'STALE_SWAP_SIMULATION');
   const {simulationBlock,simulationBlockHash}=bundle;
   await requireCurrentSwapBlock(rpc,String(this.#c.chainId),simulationBlock,simulationBlockHash);
   const balance=await readCanonicalSwapBalance(rpc,this.#c.wallet,simulationBlockHash);
   if(balance<BigInt(bundle.maximumFeeWei))return false;
   await requireCurrentSwapBlock(rpc,String(this.#c.chainId),simulationBlock,simulationBlockHash);
   if(bundle.plan.deadline<=this.#clock())return false;
   rpc.current();
   return !this.#closed&&record.stage==='prepared';
  }
  const head=await this.#provider.getBlockNumber(),block=await this.#provider.getBlock(bundle.simulationBlock);
  return Number.isSafeInteger(head)&&head>=bundle.simulationBlock&&head-bundle.simulationBlock<=2&&block?.hash===bundle.simulationBlockHash;
 }catch{return false;}}
 async submitSwapBundle(bundle,authorization,reservation,scope){
  // I_Mortal no prepared trading effects before protected threshold/JIT acceptance.
  requireAcceptedTreasuryJitSigning();
  bundle=structuredClone(bundle);authorization=structuredClone(authorization);reservation=structuredClone(reservation);scope=structuredClone(scope);
  if(!scope||digest(scope.plan)!==digest(bundle)||digest(scope.authorization)!==digest(authorization)||!await this.verifyWalletGasPlan(scope,reservation))throw Error('SWAP_PLAN_NOT_AUTHORIZED');
  const record=this.#prepared.get(digest(bundle));if(this.#closed||record?.stage!=='prepared')throw Error('SWAP_PLAN_NOT_AUTHORIZED');record.stage='submitting';
  // Native executor must recheck grant, simulation, full approval bundle, gas and
  // current root authority atomically. No fallback to the old plan-only executor.
  return this.#wallet.executePreparedDelegatedSwap(structuredClone(bundle),structuredClone(authorization),structuredClone(reservation));
 }
 async close(){this.#closed=true;this.#prepared.clear();this.#provider.destroy?.();}
 async submitThroughWallet(){throw Error('PREPARED_SWAP_BUNDLE_REQUIRED');}
}
