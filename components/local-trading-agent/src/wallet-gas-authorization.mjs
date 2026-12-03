import {requireAcceptedTreasuryJitSigning} from './treasury-jit-signing.mjs';
import {digest} from './I_Mortal-public-canonical.mjs';
import {publicReply} from './public-native-reply.mjs';
import {I_MortalGasSubmission} from './provider-result.mjs';
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {types} from 'node:util';
import {pinGateway} from './pinned-gateway.mjs';
// Trusted protected-backend composition only. A reservation must represent
// independently verified user-wallet network-fee budget, including approvals
// and failed execution. No company subsidy, gas markup or payer/key creation.
const freeze=x=>{if(x&&typeof x==='object'){Object.values(x).forEach(freeze);Object.freeze(x);}return x;};
const methods=['reserve','assertReserved','bindSubmission'];
const exact=(x,keys)=>x&&Object.getPrototypeOf(x)===Object.prototype&&Object.keys(x).sort().join(',')===[...keys].sort().join(',');
export class WalletGasAuthorization {
 #backend;#clock;#last=-1;#used=new Set();
 constructor(options){
  const deny=()=>{throw Error('WALLET_NETWORK_FEE_AUTHORITY_REQUIRED');};
  if(!options||typeof options!=='object'||types.isProxy(options))deny();
  const prototype=Object.getPrototypeOf(options);
  if(prototype!==Object.prototype&&prototype!==null)deny();
  const keys=Reflect.ownKeys(options),values=Object.create(null);
  if(keys.length!==2)deny();
  for(const key of keys){
   if(key!=='backend'&&key!=='clock')deny();
   const descriptor=Object.getOwnPropertyDescriptor(options,key);
   if(!descriptor.enumerable||!Object.hasOwn(descriptor,'value'))deny();
   values[key]=descriptor.value;
  }
  if(typeof values.clock!=='function'||types.isProxy(values.clock)||types.isGeneratorFunction(values.clock)||types.isAsyncFunction(values.clock))deny();
  this.#backend=pinGateway(values.backend,methods,'WALLET_NETWORK_FEE_AUTHORITY_REQUIRED');this.#clock=values.clock;
 }
 #now(){const n=this.#clock();if(!Number.isSafeInteger(n)||n<0||n<this.#last)throw Error();this.#last=n;return n;}
 #profile(){this.#backend.current();}
 async #call(index,input,operation){
  this.#profile();const {value}=await operation.wait(()=>this.#backend.invoke(methods[index],freeze(structuredClone(input))));
  operation.assertCurrent();this.#profile();return freeze(structuredClone(publicReply(value)));
 }
 async execute(options){
  requireAcceptedTreasuryJitSigning();
  const {venue,network,wallet,plan,authorization,validate,submit}=options;
  const operation=new I_MortalBoundedOperation(),context=Object.freeze({assertActive:()=>operation.assertCurrent(),awaitResult:call=>operation.wait(call)});
  try{
   this.#profile();this.#now();
   if(typeof venue!=='string'||!venue||typeof network!=='string'||!network||typeof wallet!=='string'||!wallet||typeof validate!=='function'||typeof submit!=='function')throw Error();
   // Bind all instructions, approval/fee details and approved caller/intent.
   // These are public execution inputs; credentials/private keys are forbidden.
   const scope=freeze(structuredClone(publicReply({protocol:'imortal-wallet-gas-scope-v1',venue,network,wallet,plan,authorization,
    payer:'user-wallet',feeMarkupUnits:'0',extraNetworkFeeAllowed:false,coverage:'all-network-costs-including-approvals-and-failures'})));
   const validateCurrent=async reservation=>{const {value}=await operation.wait(()=>validate(scope,reservation,context));operation.assertCurrent();return value===true;};
   const scopeDigest=digest(scope);
   if(this.#used.has(scopeDigest)||this.#used.size>=1000)throw Error();
   // Retain even uncertain reservations; no same-scope automatic retry. The
   // protected backend additionally needs durable cross-process reservation.
   this.#used.add(scopeDigest);
   if(await validateCurrent()!==true)throw Error();
   const before=this.#now(),r=await this.#call(0,{scope,scopeDigest},operation);
   if(!exact(r,['protocol','scopeDigest','reservationRef','payerRef','expiresAt','feeMarkupUnits','maximumNetworkFeeUnits','networkFeeAsset'])||
    r.protocol!=='imortal-wallet-gas-reserved-v1'||r.scopeDigest!==scopeDigest||
    !/^[a-f0-9]{64}$/.test(r.reservationRef)||!/^[a-f0-9]{64}$/.test(r.payerRef)||
    r.feeMarkupUnits!=='0'||r.networkFeeAsset!=='native'||typeof r.maximumNetworkFeeUnits!=='string'||!/^[1-9]\d{0,77}$/.test(r.maximumNetworkFeeUnits)||
    !Number.isSafeInteger(r.expiresAt)||r.expiresAt<=this.#now()||r.expiresAt>before+60000)throw Error();
   const reservation=freeze({...r});
   if(await this.#call(1,{scope,scopeDigest,reservation},operation)!==true||this.#now()>=reservation.expiresAt)throw Error();
   // Native validation must check actual fee payer, all instructions/calls,
   // the user-wallet payer, exact quoted gas cap and zero gas markup. It must
   // reject funding an unrelated account or charging any extra reimbursement.
   if(await validateCurrent(reservation)!==true)throw Error();
   if(await this.#call(1,{scope,scopeDigest,reservation},operation)!==true||this.#now()>=reservation.expiresAt)throw Error();
   if(await validateCurrent(reservation)!==true||this.#now()>=reservation.expiresAt)throw Error();
   this.#profile();
   const {value:submitted}=await operation.wait(()=>submit(scope,reservation));
   const {result,reference}=I_MortalGasSubmission(submitted);
   if(await this.#call(2,{scopeDigest,reservation,reference},operation)!==true)throw Error();
   if(this.#now()>=reservation.expiresAt)throw Error();
   return result;
  }catch{throw Error('WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN');}finally{operation.retire();}
 }
}

export async function walletPaidDexSubmission(options){
 requireAcceptedTreasuryJitSigning();
 const {driver,venue,network,wallet,plan,authorization,validate,submit}=options;
 if(!driver?.gasAuthorization||Object.getPrototypeOf(driver.gasAuthorization)!==WalletGasAuthorization.prototype||typeof driver.verifyWalletGasPlan!=='function')throw Error('WALLET_NETWORK_FEE_AUTHORITY_REQUIRED');
 return WalletGasAuthorization.prototype.execute.call(driver.gasAuthorization,{venue,network,wallet,plan,authorization,
  validate:async(scope,reservation,context)=>{
   context.assertActive();const {value:valid}=await context.awaitResult(()=>validate(scope));context.assertActive();if(valid!==true)return false;
   if(!reservation)return true;const {value:walletValid}=await context.awaitResult(()=>driver.verifyWalletGasPlan(scope,reservation));context.assertActive();return walletValid===true;
  },submit});
}
