import {requireAcceptedTreasuryJitSigning} from './treasury-jit-signing.mjs';
import {requireAcceptedExchangeEgress} from './I_Mortal-provider-transport.mjs';
import {types} from 'node:util';
import { Contract, getAddress } from 'ethers';
import {encodeUniswapV3ExactInput} from './uniswap-router-calldata.mjs';
import { VersionedTransaction, PublicKey } from '@solana/web3.js';
import {walletPaidDexSubmission} from './wallet-gas-authorization.mjs';
import {readBoundedResponseBytes} from './I_Mortal-bounded-response.mjs';
import {I_MortalExecutionPlan} from './execution-plan.mjs';
import {ScopedEvmDriver} from './evm-driver.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {encodeUniswapV3SingleHopQuote,decodeUniswapV3SingleHopQuote} from './uniswap-v3-single-hop-quote.mjs';
const integer = value => { if (typeof value !== 'string' || !/^[1-9]\d{0,77}$/.test(value)) throw new Error('INVALID_BASE_UNIT_AMOUNT'); return BigInt(value); };
const verifyUniswapQuoteBinding = ScopedEvmDriver.prototype.verifyUniswapQuoteBinding;
const openUniswapQuoteBinding = ScopedEvmDriver.prototype.openUniswapQuoteBinding;
const validateUniswapSwap = ScopedEvmDriver.prototype.validateSwap;

// Config is pinned native app configuration, never an untrusted QR/RPC address.
// driver verifies deployment, account ownership, on-chain delegation and decoded
// execution plans. No EOA/private owner key is accepted or created here.
export class EvmDexAdapter {
  #config; #provider; #driver;
  constructor(exchangeId, config, driver, provider = null) {
    requireAcceptedExchangeEgress();
    if (!['uniswap','pancakeswap','aerodrome','curve'].includes(exchangeId) || !driver?.verifyBinding || !driver?.validateSwap)
      throw new Error('VERIFIED_EVM_WALLET_DRIVER_REQUIRED');
    Object.defineProperty(this, 'exchangeId', {value: exchangeId, enumerable: true});
    this.#config = Object.freeze({ ...config, wallet: getAddress(config.wallet), router: getAddress(config.router), tokenIn: getAddress(config.tokenIn), tokenOut: getAddress(config.tokenOut) });
    if (!provider) throw new Error('TEE_PROTECTED_EGRESS_REQUIRED');
    this.#provider = provider; this.#driver = driver;
  }
  async #verifyBinding() {
    if (this.exchangeId === 'uniswap') {
      if (await Reflect.apply(verifyUniswapQuoteBinding, this.#driver, [this.#config, this.#provider]) !== true)
        throw new Error('EVM_DEVICE_WALLET_BINDING_REQUIRED');
      return;
    }
    const network = await this.#provider.getNetwork();
    if (network.chainId.toString() !== String(this.#config.chainId) || await this.#driver.verifyBinding(this.#config) !== true) throw new Error('EVM_DEVICE_WALLET_BINDING_REQUIRED');
  }
  async probe() {
    await this.#verifyBinding();
    return { authenticated: true, permissionVerificationRequired: true };
  }
  async verifyTradingPermissions(){return typeof this.#driver.verifyTradingPermissions==='function'&&await this.#driver.verifyTradingPermissions()===true;}
  async buildSwap({ amountIn, slippageBps, deadline }) {
    const c = this.#config, amount = integer(amountIn);
    if (!Number.isInteger(slippageBps) || slippageBps < 0 || slippageBps > 100 || !Number.isSafeInteger(deadline) || deadline <= Math.floor(Date.now()/1000) || deadline > Math.floor(Date.now()/1000)+300)
      throw new Error('INVALID_SWAP_LIMITS');
    let output, data, uniswapQuoteScope, uniswapQuoteRpc;
    if (this.exchangeId === 'uniswap') {
      if (!Number.isInteger(c.fee) || ![100,500,3000,10000].includes(c.fee)) throw new Error('INVALID_POOL_FEE');
      const request = Object.freeze({to:getAddress(c.quoter),data:encodeUniswapV3SingleHopQuote(c,amount)});
      const error = 'EVM_DEVICE_WALLET_BINDING_REQUIRED';
      const rpc = pinGateway(this.#provider, ['send'], error);
      const scope = await Reflect.apply(openUniswapQuoteBinding, this.#driver, [c, this.#provider, request]);
      if (!scope?.current()) throw Error(error);
      const raw = await rpc.invoke('send', 'eth_call', [request, scope.atBlock]);
      rpc.current();
      if (!scope.current()) throw Error(error);
      output = decodeUniswapV3SingleHopQuote(raw);
      uniswapQuoteScope = scope;
      uniswapQuoteRpc = rpc;
      const minimum = output * BigInt(10000-slippageBps)/10000n;
      data = encodeUniswapV3ExactInput(c, amount, minimum, deadline);
    } else if (this.exchangeId === 'pancakeswap') {
      const router = new Contract(c.router, ['function getAmountsOut(uint256,address[]) view returns (uint256[])','function swapExactTokensForTokens(uint256,uint256,address[],address,uint256) returns (uint256[])'], this.#provider);
      const path = [c.tokenIn,c.tokenOut];
      const amounts = await router.getAmountsOut(amount,path); output = amounts.at(-1);
      data = router.interface.encodeFunctionData('swapExactTokensForTokens',[amount,output*BigInt(10000-slippageBps)/10000n,path,c.wallet,deadline]);
    } else if (this.exchangeId === 'aerodrome') {
      const routes = [{ from:c.tokenIn,to:c.tokenOut,stable:c.stable === true,factory:getAddress(c.factory) }];
      const router = new Contract(c.router,['function getAmountsOut(uint256,(address from,address to,bool stable,address factory)[]) view returns (uint256[])','function swapExactTokensForTokens(uint256,uint256,(address from,address to,bool stable,address factory)[],address,uint256) returns (uint256[])'],this.#provider);
      const amounts = await router.getAmountsOut(amount,routes); output = amounts.at(-1);
      data=router.interface.encodeFunctionData('swapExactTokensForTokens',[amount,output*BigInt(10000-slippageBps)/10000n,routes,c.wallet,deadline]);
    } else {
      // Explicit pool ABI profile; incompatible Curve pools require a new adapter.
      if (!Number.isInteger(c.indexIn) || !Number.isInteger(c.indexOut) || c.indexIn < 0 || c.indexOut < 0 || c.indexIn === c.indexOut) throw new Error('INVALID_CURVE_POOL_INDICES');
      const pool = new Contract(c.router,['function get_dy(int128,int128,uint256) view returns (uint256)','function exchange(int128,int128,uint256,uint256,address) returns (uint256)'],this.#provider);
      output=await pool.get_dy(c.indexIn,c.indexOut,amount);
      data=pool.interface.encodeFunctionData('exchange',[c.indexIn,c.indexOut,amount,output*BigInt(10000-slippageBps)/10000n,c.wallet]);
    }
    const minimum = output * BigInt(10000-slippageBps)/10000n;
    if (minimum <= 0n) throw new Error('NO_EXECUTABLE_QUOTE');
    const plan = Object.freeze({ exchangeId:this.exchangeId,chainId:String(c.chainId),wallet:c.wallet,to:c.router,value:'0',data,
      tokenIn:c.tokenIn,tokenOut:c.tokenOut,amountIn:amount.toString(),minimumOut:minimum.toString(),deadline });
    const validated = uniswapQuoteScope
      ? await Reflect.apply(validateUniswapSwap, this.#driver, [plan])
      : await this.#driver.validateSwap(plan);
    if (validated !== true) throw new Error('SWAP_PLAN_NOT_AUTHORIZED');
    if (uniswapQuoteScope) {
      if (!await uniswapQuoteScope.confirmBlock() || !uniswapQuoteScope.current())
        throw Error('EVM_DEVICE_WALLET_BINDING_REQUIRED');
      uniswapQuoteRpc.current();
      if (deadline <= Math.floor(Date.now()/1000)) throw Error('INVALID_SWAP_LIMITS');
    }
    return plan;
  }
  async prepareSwap(intent,nativeWallet) {
    const {prepareEvmSwap}=await import('./swap-preflight.mjs');
    return prepareEvmSwap({adapter:this,configuration:this.#config,provider:this.#provider,nativeWallet,intent});
  }
  async submit(plan, authorizedIntent) {
    requireAcceptedTreasuryJitSigning();
    const bundle=plan?.plan?plan:await this.prepareSubmission(plan,authorizedIntent);
    return walletPaidDexSubmission({driver:this.#driver,venue:this.exchangeId,network:String(this.#config.chainId),wallet:this.#config.wallet,plan:bundle,authorization:authorizedIntent,
      validate:scope=>this.#driver.validateSwapBundle(scope.plan,scope.authorization),
      submit:(scope,reservation)=>this.#driver.submitSwapBundle(scope.plan,scope.authorization,reservation,scope)});
  }
  async prepareSubmission(plan,authorizedIntent){
    requireAcceptedTreasuryJitSigning();
    if(!this.#driver.gasAuthorization)throw Error('WALLET_NETWORK_FEE_AUTHORITY_REQUIRED');
    if(['prepareSwapBundle','validateSwapBundle','submitSwapBundle'].some(k=>typeof this.#driver[k]!=='function'))throw Error('NATIVE_PREPARED_SWAP_EXECUTOR_REQUIRED');
    return this.#driver.prepareSwapBundle(plan,authorizedIntent);
  }
  async close() { this.#provider.destroy();await this.#driver.close?.(); }
}

export class SolanaDexAdapter {
  #driver; #config; #fetch;
  constructor(exchangeId, config, driver, fetchImpl) {
    requireAcceptedExchangeEgress();
    if (!['jupiter','raydium'].includes(exchangeId) || !driver?.verifyBinding || !driver?.validateTransaction || !driver?.signAndSubmit) throw new Error('VERIFIED_SOLANA_DRIVER_REQUIRED');
    Object.defineProperty(this, 'exchangeId', {value: exchangeId, enumerable: true});
    this.#config=Object.freeze({...config}); this.#driver=driver; this.#fetch=fetchImpl;
    new PublicKey(config.wallet); new PublicKey(config.tokenIn); new PublicKey(config.tokenOut);
  }
  async probe() {
    if (await this.#driver.verifyBinding(this.#config) !== true) throw new Error('SOLANA_DEVICE_WALLET_BINDING_REQUIRED');
    return {authenticated:true,permissionVerificationRequired:true};
  }
  #requireTransport(){if(typeof this.#fetch!=='function'||types.isProxy(this.#fetch))throw Error('DEX_QUOTE_TRANSPORT_REQUIRED');}
  async #request(url, options={}) {
    this.#requireTransport();
    try{
      const response=await this.#fetch(url,{...options,redirect:'error',signal:AbortSignal.timeout(15000)});
      if(!response.ok)throw Error();
      const raw=new TextDecoder('utf-8',{fatal:true}).decode(await readBoundedResponseBytes(response,{maximum:1000000,timeoutMs:15000})),key=this.#config.apiKey;
      const data=JSON.parse(raw),normalized=JSON.stringify(data);
      if(key&&[key,Buffer.from(key).toString('hex'),Buffer.from(key).toString('hex').toUpperCase(),Buffer.from(key).toString('base64'),Buffer.from(key).toString('base64url')].some(v=>raw.includes(v)||normalized.includes(v)))throw Error();
      return data;
    }catch{throw Error('DEX_QUOTE_REQUEST_FAILED');}
  }
  async verifyTradingPermissions(){return typeof this.#driver.verifyTradingPermissions==='function'&&await this.#driver.verifyTradingPermissions()===true;}
  async buildSwap({amountIn,slippageBps}) {
    this.#requireTransport();
    integer(amountIn);
    if(!Number.isInteger(slippageBps)||slippageBps<0||slippageBps>100) throw new Error('INVALID_SWAP_LIMITS');
    const c=this.#config; let transaction, quote;
    if(this.exchangeId==='jupiter') {
      if(!c.apiKey) throw new Error('JUPITER_API_KEY_REQUIRED');
      const query=new URLSearchParams({inputMint:c.tokenIn,outputMint:c.tokenOut,amount:amountIn,taker:c.wallet,slippageBps:String(slippageBps)});
      quote=await this.#request('https://api.jup.ag/swap/v2/order?'+query,{headers:{'x-api-key':c.apiKey}});
      if(typeof quote.requestId!=='string'||!/^[A-Za-z0-9_-]{1,160}$/.test(quote.requestId)||typeof quote.outAmount!=='string'||!/^[1-9]\d{0,77}$/.test(quote.outAmount))throw Error('INVALID_SWAP_TRANSACTION');
      transaction=quote.transaction;
    } else {
      // This path trades token accounts (including WSOL), not automatic native
      // SOL wrapping. The protected binding must identify the input token account.
      try{new PublicKey(c.inputTokenAccount);if(c.outputTokenAccount)new PublicKey(c.outputTokenAccount);}catch{throw Error('RAYDIUM_TOKEN_ACCOUNT_REQUIRED');}
      if(!c.inputTokenAccount)throw Error('RAYDIUM_TOKEN_ACCOUNT_REQUIRED');
      const query=new URLSearchParams({inputMint:c.tokenIn,outputMint:c.tokenOut,amount:amountIn,slippageBps:String(slippageBps),txVersion:'V0'});
      quote=await this.#request('https://transaction-v1.raydium.io/compute/swap-base-in?'+query);
      const q=quote?.data;
      if(quote.success!==true||q?.swapType!=='BaseIn'||q.inputMint!==c.tokenIn||q.outputMint!==c.tokenOut||q.inputAmount!==amountIn||
        typeof q.outputAmount!=='string'||!/^[1-9]\d{0,77}$/.test(q.outputAmount)||typeof q.otherAmountThreshold!=='string'||!/^[1-9]\d{0,77}$/.test(q.otherAmountThreshold)||
        q.slippageBps!==slippageBps||BigInt(q.otherAmountThreshold)>BigInt(q.outputAmount)||BigInt(q.otherAmountThreshold)<BigInt(q.outputAmount)*BigInt(10000-slippageBps)/10000n)throw Error('NO_EXECUTABLE_QUOTE');
      const result=await this.#request('https://transaction-v1.raydium.io/transaction/swap-base-in',{
        method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({wallet:c.wallet,swapResponse:quote,txVersion:'V0',computeUnitPriceMicroLamports:'0',wrapSol:false,unwrapSol:false,inputAccount:c.inputTokenAccount,...(c.outputTokenAccount?{outputAccount:c.outputTokenAccount}:{})})});
      if(!result.success || result.data?.length!==1) throw new Error('MULTI_TRANSACTION_ROUTE_NOT_SUPPORTED');
      transaction=result.data[0].transaction;
    }
    if(typeof transaction!=='string'||transaction.length>16384||!transaction.length||!/^[A-Za-z0-9+/]*={0,2}$/.test(transaction)||Buffer.from(transaction,'base64').toString('base64')!==transaction) throw new Error('INVALID_SWAP_TRANSACTION');
    let decoded;try{decoded=VersionedTransaction.deserialize(Buffer.from(transaction,'base64'));}catch{throw Error('INVALID_SWAP_TRANSACTION');}
    // This integration uses user-paid network gas. Provider-sponsored/gasless
    // messages require a separately accepted policy and cannot silently replace it.
    if(decoded.message.staticAccountKeys[0]?.toBase58()!==c.wallet)throw Error('SOLANA_USER_FEE_PAYER_REQUIRED');
    const intent=Object.freeze({exchangeId:this.exchangeId,wallet:c.wallet,tokenIn:c.tokenIn,tokenOut:c.tokenOut,amountIn,slippageBps});
    // Driver must resolve lookup tables and verify every instruction, authority,
    // account, recipient, fee and CPI route. Merely recognizing program IDs is insufficient.
    const publicPlan=I_MortalExecutionPlan({transaction,intent,quote});
    if(await this.#driver.validateTransaction(decoded,publicPlan.intent,publicPlan.quote)!==true||Buffer.from(decoded.serialize()).toString('base64')!==transaction) throw new Error('SOLANA_TRANSACTION_NOT_AUTHORIZED');
    return publicPlan;
  }
  async submit(plan,authorizedIntent) {
    requireAcceptedTreasuryJitSigning();
    if(this.exchangeId==='jupiter'&&typeof this.#driver.executeJupiterOrder!=='function')throw Error('PROTECTED_JUPITER_EXECUTOR_REQUIRED');
    // Serialize the exact message before crossing the sponsorship boundary;
    // reconstruct only those pinned bytes for native validation/submission.
    const publicPlan=I_MortalExecutionPlan(plan);
    if(typeof publicPlan.transaction!=='string'||!publicPlan.transaction.length||publicPlan.transaction.length>16384||!/^[A-Za-z0-9+/]*={0,2}$/.test(publicPlan.transaction)||Buffer.from(publicPlan.transaction,'base64').toString('base64')!==publicPlan.transaction)throw Error('INVALID_SWAP_TRANSACTION');
    return walletPaidDexSubmission({driver:this.#driver,venue:this.exchangeId,network:String(this.#config.network??'solana'),wallet:this.#config.wallet,plan:publicPlan,authorization:authorizedIntent,
      validate:scope=>this.#driver.validateTransaction(VersionedTransaction.deserialize(Buffer.from(scope.plan.transaction,'base64')),scope.plan.intent,scope.plan.quote,scope.authorization),
      submit:(scope,reservation)=>this.exchangeId==='jupiter'
        ?this.#driver.executeJupiterOrder(VersionedTransaction.deserialize(Buffer.from(scope.plan.transaction,'base64')),scope.authorization,reservation,{requestId:scope.plan.quote.requestId,intent:scope.plan.intent,quote:scope.plan.quote})
        :this.#driver.signAndSubmit(VersionedTransaction.deserialize(Buffer.from(scope.plan.transaction,'base64')),scope.authorization,reservation)});
  }
  async close() {}
}

// Hyperliquid has its own approved API-wallet model; no Solidity owner key is
// silently converted into a Hyperliquid master/signing key.
export class HyperliquidAdapter {
  #driver;
  constructor(driver) {
    requireAcceptedExchangeEgress();
    if(!driver?.verifyApprovedAgent||!driver?.placeOrder||!driver?.cancelOrder) throw new Error('HYPERLIQUID_APPROVED_AGENT_DRIVER_REQUIRED');
    this.#driver=driver;
  }
  async probe() {
    if(await this.#driver.verifyApprovedAgent()!==true) throw new Error('HYPERLIQUID_AGENT_NOT_APPROVED');
    return {authenticated:true,permissionVerificationRequired:true};
  }
  async verifyTradingPermissions(){return typeof this.#driver.verifyTradingPermissions==='function'&&await this.#driver.verifyTradingPermissions()===true;}
  async placeLimit(intent) { requireAcceptedTreasuryJitSigning();return this.#driver.placeOrder(intent); }
  async cancel(id,market) { requireAcceptedTreasuryJitSigning();return this.#driver.cancelOrder(id,market); }
  async close() {}
}
