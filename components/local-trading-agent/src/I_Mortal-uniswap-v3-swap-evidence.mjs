// Pending protected-host selection. The receipt port supplies complete raw
// log observations and the independent registry qualifies the deployment and
// exact-transfer token contracts at the referenced block.
import {transactionExplorer} from '../../account-authentication-host/wwwroot/transaction-explorer.mjs';
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {arbitrumNitroFirstBlock,decodeOpStackOperatorFee,isOpStackSwapHistoryChain} from './I_Mortal-evm-history-wire.mjs';
import {digest} from './I_Mortal-public-canonical.mjs';
import {transactionRecord} from './I_Mortal-transaction-record.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {publicReply} from './public-native-reply.mjs';

const error='PROTECTED_UNISWAP_SWAP_EVIDENCE_REQUIRED';
const transferTopic='0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const swapTopic='0xc42079f94a6350d7e6235f29174924f928cc2ac818eb64fed8004e115fbcca67';
const tempoFeeManager='0xfeec000000000000000000000000000000000000';
const modulus=1n<<256n;
const fields=(value,names)=>value&&Object.keys(value).sort().join(',')===names;
const lower=value=>typeof value==='string'?value.toLowerCase():null;
const integer=value=>Number.isSafeInteger(value)&&value>=0;
const address=value=>typeof value==='string'&&/^0x[0-9a-f]{40}$/i.exec(value)?.[0]===value&&!/^0x0{40}$/.test(value);
const hash=value=>typeof value==='string'&&/^0x[0-9a-f]{64}$/i.exec(value)?.[0]===value;
const word=value=>value.toString(16).padStart(64,'0');
const topic=address=>'0x'+address.slice(2).padStart(64,'0');
const same=(value,other)=>lower(value)===lower(other);
const positiveUnits=value=>typeof value==='string'&&/^[1-9]\d{0,77}$/.exec(value)?.[0]===value;
const nonnegativeUnits=value=>value==='0'||positiveUnits(value);
const feeNetworks=new Map([
 ['1',['ethereum','eth','1']],
 ['10',['optimism','optimism mainnet','optimism-mainnet','op mainnet','op-mainnet','10']],
 ['56',['bnb chain','bnb-smart-chain','bnb','bsc','56']],
 ['130',['unichain','130']],
 ['143',['monad','143']],
 ['196',['x layer','x-layer','xlayer','196']],
 ['324',['zksync','zksync era','324']],
 ['480',['world chain','world-chain','worldchain','480']],
 ['1868',['soneium','1868']],
 ['4217',['tempo','4217']],
 ['4326',['megaeth','4326']],
 ['4663',['robinhood chain','robinhood','robinhood-chain','4663']],
 ['5042',['arc','arc mainnet','5042']],
 ['57073',['ink','57073']],
 ['7777777',['zora','zora-network','7777777']],
 ['8453',['base','8453']],
 ['137',['polygon','polygon pos','polygon-pos','polygon_pos','137']],
 ['42161',['arbitrum','arbitrum one','arbitrum-one','42161']],
 ['42220',['celo','42220']],
 ['43114',['avalanche','avalanche c-chain','avax','43114']],
 ['59144',['linea','linea mainnet','59144']],
 ['99901',['elysium','elysium mainnet','99901']],
]);
const nonEthFeeAssets=new Map([['56','BNB'],['137','POL'],['143','MON'],['196','OKB'],['5042','USDC'],['42220','CELO'],['43114','AVAX'],['99901','HYPE']]);
const celoL2FirstBlock=31056500;
// Use a conservative UTC boundary after Polygon's September 4, 2024 POL launch.
const polygonPolSince=Date.UTC(2024,8,5);
// Limit X Layer fee claims to blocks after OKX's updated Jovian announcement.
const xLayerJovianSince=Date.UTC(2026,6,3);

export function uniswapV3SwapScope(row){
 const proof=row.chainSettlement,network=transactionExplorer(proof)?.network;
 if(row.type!=='swap'||row.venue!=='uniswap'||row.status!=='confirmed'||row.mode!=='live'||
    row.direction!=='exchange'||!['manual','agent'].includes(row.origin)||!network||
    !hash(row.reference)||!same(row.reference,proof.transactionHash)||!hash(proof.blockHash)||!integer(proof.blockNumber)||
    ![lower(network),proof.chainId,...(feeNetworks.get(proof.chainId)??[])].includes(lower(row.network))||
    !address(row.from)||!same(row.from,row.to)||
    !address(row.tokenContract)||!address(row.counterTokenContract)||same(row.tokenContract,row.counterTokenContract))return null;
 const settled=row.fees.filter(fee=>['charged','refunded'].includes(fee.status));
 const [fee]=settled;
 const tempo=proof.chainId==='4217';
 if(settled.length>1||tempo&&!fee||fee&&(fee.kind!=='network'||fee.status!=='charged'||
    !tempo&&fee.asset!==(nonEthFeeAssets.get(proof.chainId)??'ETH')||
    !feeNetworks.get(proof.chainId)?.includes(lower(fee.network))||typeof fee.amount!=='string'||
    fee.includedInPlatformFee===true||fee.reference!=null&&!same(fee.reference,proof.transactionHash)||
    proof.chainId==='42161'&&proof.blockNumber<arbitrumNitroFirstBlock||
    proof.chainId==='42220'&&proof.blockNumber<celoL2FirstBlock))return null;
 return {proof,ownerAddress:lower(row.from),fee};
}

function tokenUnits(text,format,decimals){
 const [whole,fraction='']=text.split('.');
 if(format==='base-units')return fraction?null:BigInt(whole);
 return fraction.length<=decimals?BigInt(whole+fraction.padEnd(decimals,'0')):null;
}

function matchesToken(token,contract,symbol){
 return fields(token,'contract,decimals,symbol')&&same(token.contract,contract)&&token.symbol===symbol&&
  integer(token.decimals)&&token.decimals<=30;
}

function matchesLog(log,contract,topics,data){
 return same(log.address,contract)&&log.topics.every((value,index)=>same(value,topics[index]))&&same(log.data,data);
}

function executionGasFee(gas,chainId){
 const opStack=isOpStackSwapHistoryChain(chainId),nitro=['42161','4663','99901'].includes(chainId);
 const monad=chainId==='143',avalanche=chainId==='43114',needsLimit=monad||avalanche;
 const names='effectiveGasPriceWei,'+(needsLimit?'gasLimit,':'')+'gasUsed,'+(opStack?'l1FeeWei,':nitro?'gasUsedForL1,':'')+'transactionType';
 if(!fields(gas,names))return null;
 const validPrice=chainId==='4326'?nonnegativeUnits(gas.effectiveGasPriceWei):positiveUnits(gas.effectiveGasPriceWei);
 if(gas.transactionType!==2||!validPrice||!positiveUnits(gas.gasUsed)||
    opStack&&!nonnegativeUnits(gas.l1FeeWei)||nitro&&!nonnegativeUnits(gas.gasUsedForL1))return null;
 const gasUsed=BigInt(gas.gasUsed),price=BigInt(gas.effectiveGasPriceWei);
 // Nitro includes parent-chain posting gas in gasUsed. The subtotal is corroboration
 // only and cannot be added a second time.
 if(nitro&&BigInt(gas.gasUsedForL1)>=gasUsed)return null;
 let chargedGas=gasUsed;
 if(needsLimit){
  if(!positiveUnits(gas.gasLimit))return null;
  const gasLimit=BigInt(gas.gasLimit);
  if(gasLimit>=(1n<<64n)||gasUsed>gasLimit)return null;
  // Only accept receipts where the minimum gas charge cannot change the total.
  if(avalanche&&gasUsed<(gasLimit+1n)/2n)return null;
  if(monad)chargedGas=gasLimit;
 }
 const total=chargedGas*price;
 return gasUsed<(1n<<64n)&&total<modulus?total:null;
}

export class UniswapV3SwapEvidence{
 #receipt;#registry;#operatorFees;#opStackOperatorFees;

 constructor(receipt,registry,operatorFees,opStackOperatorFees){
  if(receipt===registry||operatorFees===receipt||operatorFees===registry||opStackOperatorFees!==undefined&&
     [receipt,registry,operatorFees].includes(opStackOperatorFees))throw Error(error);
  this.#receipt=pinGateway(receipt,['readSwapReceipt'],error);
  this.#registry=pinGateway(registry,['readV3Pool'],error);
  this.#operatorFees=operatorFees===undefined?null:pinGateway(operatorFees,['readBaseOperatorFee'],error);
  this.#opStackOperatorFees=opStackOperatorFees===undefined?null:pinGateway(opStackOperatorFees,['readOpStackOperatorFee'],error);
 }

 async verifySwap(input){
  const operation=new I_MortalBoundedOperation();
  try{
   const row=transactionRecord(input),scope=uniswapV3SwapScope(row);
   if(!scope)return false;
   const {proof,ownerAddress:wallet,fee}=scope;
   const tempo=proof.chainId==='4217';
   const base=proof.chainId==='8453',opStack=isOpStackSwapHistoryChain(proof.chainId);
   const feeSource=base?this.#operatorFees:opStack?this.#opStackOperatorFees:null;
   if(opStack&&fee&&!feeSource)return false;
   const invoke=async(port,method,query)=>publicReply((await operation.wait(()=>port.invoke(method,Object.freeze(query)))).value);
   const receipt=await invoke(this.#receipt,'readSwapReceipt',{chainId:proof.chainId,transactionHash:lower(proof.transactionHash)});
   const hasGas=receipt&&Object.hasOwn(receipt,'gas');
   if(!fields(receipt,'blockHash,blockNumber,blockTimeMs,chainId,from,'+(hasGas?'gas,':'')+
      'logs,status,'+(tempo?'tempoFee,':'')+'to,transactionHash,valueWei')||
      receipt.chainId!==proof.chainId||!same(receipt.transactionHash,proof.transactionHash)||
      !same(receipt.blockHash,proof.blockHash)||receipt.blockNumber!==proof.blockNumber||!integer(receipt.blockTimeMs)||
      proof.confirmedAt!==undefined&&proof.confirmedAt!==receipt.blockTimeMs||receipt.status!==1||receipt.valueWei!=='0'||
      !same(receipt.from,wallet)||!address(receipt.to)||!Array.isArray(receipt.logs)||receipt.logs.length!==(tempo?4:3))return false;
   if(tempo&&hasGas)return false;
   if(!tempo&&(fee||hasGas)){
    const execution=executionGasFee(receipt.gas,proof.chainId);
    if(execution===null)return false;
    if(fee){
     if(proof.chainId==='137'&&receipt.blockTimeMs<polygonPolSince)return false;
     if(proof.chainId==='196'&&receipt.blockTimeMs<xLayerJovianSince)return false;
     let total=execution;
     if(feeSource){
      // The reader must use the chain's fee rules at this exact canonical block.
      const query={chainId:proof.chainId,blockHash:lower(proof.blockHash),blockNumber:proof.blockNumber,gasUsed:receipt.gas.gasUsed};
      const method=base?'readBaseOperatorFee':'readOpStackOperatorFee';
      const operator=decodeOpStackOperatorFee(await invoke(feeSource,method,query),query);
      if(operator===null)return false;
      total+=BigInt(receipt.gas.l1FeeWei)+operator;
     }
     if(total>=modulus||total!==tokenUnits(fee.amount,'display',18))return false;
    }
   }
   for(const log of receipt.logs){
    if(!fields(log,'address,blockHash,blockNumber,data,logIndex,removed,topics,transactionHash')||
       !address(log.address)||!same(log.blockHash,proof.blockHash)||log.blockNumber!==proof.blockNumber||
       !same(log.transactionHash,proof.transactionHash)||log.removed!==false||!integer(log.logIndex)||
       !Array.isArray(log.topics)||log.topics.length!==3||!log.topics.every(hash))return false;
   }
   if(new Set(receipt.logs.map(log=>log.logIndex)).size!==receipt.logs.length)return false;
   const swaps=receipt.logs.filter(log=>same(log.topics[0],swapTopic));
   if(swaps.length!==1)return false;
   const [swap]=swaps,pool=lower(swap.address),router=lower(receipt.to);
   if(new Set([pool,router,wallet,lower(row.tokenContract),lower(row.counterTokenContract)]).size!==5||
      !same(swap.topics[1],topic(router))||!same(swap.topics[2],topic(wallet))||typeof swap.data!=='string'||
      /^0x[0-9a-f]{320}$/i.exec(swap.data)?.[0]!==swap.data)return false;
   const query={chainId:proof.chainId,blockHash:lower(proof.blockHash),blockNumber:proof.blockNumber,pool,router};
   const profile=await invoke(this.#registry,'readV3Pool',query);
   if(!fields(profile,'blockHash,blockNumber,chainId,pool,router,token0,token1')||profile.chainId!==query.chainId||
      !same(profile.blockHash,query.blockHash)||profile.blockNumber!==query.blockNumber||
      !same(profile.pool,pool)||!same(profile.router,router))return false;
   const zeroForOne=same(profile.token0?.contract,row.tokenContract);
   const [inputToken,outputToken]=zeroForOne?[profile.token0,profile.token1]:[profile.token1,profile.token0];
   if(!matchesToken(inputToken,row.tokenContract,row.asset)||
      !matchesToken(outputToken,row.counterTokenContract,row.counterAsset))return false;
   if(tempo){
    const feeEvidence=receipt.tempoFee;
    if(!fields(feeEvidence,'feePayer,feeToken')||!same(feeEvidence.feePayer,wallet)||typeof feeEvidence.feeToken!=='string'||
       !/^0x20c000000000000000000000[0-9a-f]{16}$/.test(feeEvidence.feeToken)||
       [wallet,pool,router].includes(tempoFeeManager))return false;
    const matches=[inputToken,outputToken].filter(token=>token.symbol===fee.asset);
    if(matches.length!==1||matches[0].decimals!==6||!same(matches[0].contract,feeEvidence.feeToken))return false;
    const units=tokenUnits(fee.amount,'display',6);
    const feeLog=receipt.logs.at(-1);
    if(!units||units>=modulus||feeLog.logIndex<=swap.logIndex||
       !matchesLog(feeLog,feeEvidence.feeToken,[transferTopic,topic(wallet),topic(tempoFeeManager)],'0x'+word(units)))return false;
   }
   const amountIn=tokenUnits(row.amount,row.amountFormat,inputToken.decimals);
   const amountOut=tokenUnits(row.counterAmount,row.amountFormat,outputToken.decimals);
   if(amountIn===null||amountOut===null||amountIn<=0n||amountOut<=0n||amountIn>=modulus/2n||amountOut>modulus/2n)return false;
   const amount0=word(zeroForOne?amountIn:modulus-amountOut),amount1=word(zeroForOne?modulus-amountOut:amountIn);
   if(lower(swap.data.slice(2,130))!==amount0+amount1)return false;
   const inputTopics=[transferTopic,topic(wallet),topic(pool)],outputTopics=[transferTopic,topic(pool),topic(wallet)];
   const swapLogs=tempo?receipt.logs.slice(0,3):receipt.logs;
   if(!swapLogs.some(log=>matchesLog(log,inputToken.contract,inputTopics,'0x'+word(amountIn)))||
      !swapLogs.some(log=>matchesLog(log,outputToken.contract,outputTopics,'0x'+word(amountOut))))return false;
   if(digest(profile)!==digest(await invoke(this.#registry,'readV3Pool',query)))return false;
   this.#receipt.current();
   this.#registry.current();
   this.#operatorFees?.current();
   this.#opStackOperatorFees?.current();
   operation.assertCurrent();
   return true;
  }catch{throw Error(error);}
  finally{operation.retire();}
 }
}
