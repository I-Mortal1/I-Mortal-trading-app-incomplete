// Pending protected-host selection. The chain reader must supply independently
// authenticated, finalized observations and the wallet reader must attest ownership.
import {canonicalNetwork} from '../../account-authentication-host/wwwroot/network-directory.mjs';
import {transactionExplorer} from '../../account-authentication-host/wwwroot/transaction-explorer.mjs';
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {arbitrumNitroFirstBlock,isArbitrumNitroHistoryChain,isOpStackNativeHistoryChain} from './I_Mortal-evm-history-wire.mjs';
import {digest} from './I_Mortal-public-canonical.mjs';
import {transactionRecord} from './I_Mortal-transaction-record.mjs';
import {uniswapV3SwapScope} from './I_Mortal-uniswap-v3-swap-evidence.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {publicReply} from './public-native-reply.mjs';

const code='PROTECTED_TRANSFER_SETTLEMENT_REQUIRED';
const deny=()=>{throw Error(code);};
const nativeFeeNetworks=new Map([
 ['1',new Set(['ethereum','eth','1'])],
 ['8453',new Set(['base','8453'])],
 ['84532',new Set(['base sepolia (testnet)','base sepolia','base-sepolia','84532'])],
 ['10',new Set(['optimism','optimism mainnet','optimism-mainnet','op mainnet','op-mainnet','10'])],
 ['11155420',new Set(['op sepolia (testnet)','op sepolia','op-sepolia','optimism sepolia','optimism-sepolia','11155420'])],
 ['42161',new Set(['arbitrum','arbitrum one','arbitrum-one','42161'])],
 ['11155111',new Set(['ethereum sepolia (testnet)','ethereum sepolia','ethereum-sepolia','sepolia','11155111'])],
 ['421614',new Set(['arbitrum sepolia (testnet)','arbitrum sepolia','arbitrum-sepolia','421614'])],
]);
const tokenNetworkAliases=new Map([
 ['56',new Set(['bsc','bnb','bnb-smart-chain'])],
 ['42161',new Set(['arbitrum-one','arbitrum one'])],
]);
const address=value=>typeof value==='string'&&/^0x[0-9a-f]{40}$/i.exec(value)?.[0]===value;
const hash=value=>typeof value==='string'&&/^0x[0-9a-f]{64}$/i.exec(value)?.[0]===value;
const lower=value=>typeof value==='string'?value.toLowerCase():null;
const integer=value=>Number.isSafeInteger(value)&&value>=0;
const fields=(value,names)=>value&&Object.keys(value).sort().join(',')===names;
const transferTopic='0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const deviceExecutionTopic='0x33e3e57dafbcaa9d67e3e29d9d71d667f3803457e8a65826d9fbd828d8b312c5';
const receiptFields='blockHash,blockNumber,blockTimeMs,chainId,feeWei,from,input,recipientCode,status,to,transactionHash';
const itemizedReceiptFields=receiptFields.replace(',recipientCode,',',networkFeeBreakdown,recipientCode,')+',valueWei';
const tokenReceiptFields='blockHash,blockNumber,blockTimeMs,chainId,from,input,status,to,transactionHash,transferLogs,valueWei';
const deviceReceiptFields='blockHash,blockNumber,blockTimeMs,callPrefix,calldataBytes,chainId,deviceExecution,from,status,to,transactionHash,transferLogs,valueWei';
const transferLogFields='address,blockHash,blockNumber,data,logIndex,removed,topics,transactionHash';
const deviceLogFields='address,blockHash,blockNumber,deviceNonce,logIndex,removed,topics,transactionHash,valueWei';
const executionFields='blockHash,blockNumber,blockTimeMs,chainId,effects,from,status,to,transactionHash,valueWei';
const zeroAddress='0x'+'0'.repeat(40);
const word=value=>value.toString(16).padStart(64,'0');
const addressWord=value=>lower(value).slice(2).padStart(64,'0');

function units(amount,format,decimals){
 if(format==='base-units')return /^(0|[1-9]\d{0,77})$/.exec(amount)?.[0]===amount?BigInt(amount):null;
 const [whole,fraction='']=amount.split('.');
 if(fraction.length>decimals)return null;
 return BigInt(whole+fraction.padEnd(decimals,'0'));
}

function inTransferNetwork(row,proof){
 const name=lower(row.network),nativeNames=nativeFeeNetworks.get(proof.chainId);
 if(!row.tokenContract)return nativeNames?.has(name);
 const explorer=transactionExplorer(proof);
 if(!explorer||proof.chainId==='solana:mainnet')return false;
 const key=value=>canonicalNetwork(value.replace(/ \(testnet\)$/,'').replaceAll(' ','-'));
 return name===proof.chainId||nativeNames?.has(name)||tokenNetworkAliases.get(proof.chainId)?.has(name)||
  key(name)===key(lower(explorer.network));
}

function transferScope(row){
 const proof=row.chainSettlement;
 if(row.status!=='confirmed'||row.mode!=='live'||(!row.tokenContract&&row.asset!=='ETH')||row.venue||row.counterAsset||row.counterAmount||
    !['send','receive'].includes(row.type)||row.direction!==(row.type==='send'?'out':'in')||
    !proof||!inTransferNetwork(row,proof)||!hash(row.reference)||
    lower(row.reference)!==lower(proof.transactionHash)||!hash(proof.blockHash)||!integer(proof.blockNumber)||
    !address(row.from)||!address(row.to)||lower(row.from)===lower(row.to)||
    [row.from,row.to,row.tokenContract].some(value=>lower(value)===zeroAddress))return null;
 return {proof,ownerAddress:lower(row.type==='send'?row.from:row.to)};
}

function logInReceipt(log,proof,names){
 return fields(log,names)&&
  lower(log.blockHash)===lower(proof.blockHash)&&log.blockNumber===proof.blockNumber&&
  lower(log.transactionHash)===lower(proof.transactionHash)&&integer(log.logIndex)&&log.removed===false&&
  Array.isArray(log.topics);
}

function matchesTokenLog(row,proof,amount,observed){
 if(!Array.isArray(observed.transferLogs)||observed.transferLogs.length!==1)return false;
 const [log]=observed.transferLogs;
 return logInReceipt(log,proof,transferLogFields)&&lower(log.address)===lower(row.tokenContract)&&log.topics.length===3&&
  lower(log.topics[0])===transferTopic&&lower(log.topics[1])==='0x'+addressWord(row.from)&&
  lower(log.topics[2])==='0x'+addressWord(row.to)&&lower(log.data)==='0x'+word(amount);
}

function tokenTransferCall(row,amount){return 'a9059cbb'+addressWord(row.to)+word(amount);}

function matchesReceipt(proof,observed,names){
 return fields(observed,names)&&observed.chainId===proof.chainId&&
  lower(observed.transactionHash)===lower(proof.transactionHash)&&lower(observed.blockHash)===lower(proof.blockHash)&&
  observed.blockNumber===proof.blockNumber&&observed.status===1&&integer(observed.blockTimeMs)&&
  (proof.confirmedAt===undefined||proof.confirmedAt===observed.blockTimeMs);
}

function matchesTransfer(row,proof,amount,observed){
 const token=!!row.tokenContract;
 const arbitrumNative=!token&&isArbitrumNitroHistoryChain(proof.chainId);
 const opStackNative=!token&&isOpStackNativeHistoryChain(proof.chainId);
 const itemized=(opStackNative||arbitrumNative)&&matchesReceipt(proof,observed,itemizedReceiptFields);
 if(opStackNative&&proof.chainId!=='8453'&&!itemized)return false;
 if(arbitrumNative&&(!itemized||proof.chainId==='42161'&&proof.blockNumber<arbitrumNitroFirstBlock))return false;
 if(!(matchesReceipt(proof,observed,receiptFields+(token?',transferLogs':'')+',valueWei')||
      token&&matchesReceipt(proof,observed,tokenReceiptFields)||itemized)||
    lower(observed.from)!==lower(row.from))return false;
 if(itemized){
  const breakdown=observed.networkFeeBreakdown;
  if(!fields(breakdown,arbitrumNative?'executionWei,l1DataWei':'executionWei,l1DataWei,operatorWei')||
     Object.values(breakdown).some(value=>typeof value!=='string'||/^(0|[1-9]\d{0,77})$/.exec(value)?.[0]!==value))return false;
  const {executionWei,l1DataWei,operatorWei='0'}=breakdown;
  const total=BigInt(executionWei)+BigInt(l1DataWei)+BigInt(operatorWei);
  if(executionWei==='0'||total>=(1n<<256n)||total.toString()!==observed.feeWei)return false;
 }
 if(token?(lower(observed.to)!==lower(row.tokenContract)||observed.valueWei!=='0'||
      lower(observed.input)!=='0x'+tokenTransferCall(row,amount)||!matchesTokenLog(row,proof,amount,observed)):
    observed.input!=='0x'||observed.recipientCode!=='0x'||lower(observed.to)!==lower(row.to)||observed.valueWei!==amount.toString())return false;
 const settled=row.fees.filter(fee=>['charged','refunded'].includes(fee.status));
 if(!settled.length)return true;
 if(row.type!=='send'||settled.length!==1)return false;
 const [fee]=settled;
 return fee.kind==='network'&&fee.status==='charged'&&fee.asset==='ETH'&&
  nativeFeeNetworks.get(proof.chainId)?.has(lower(fee.network))&&typeof fee.amount==='string'&&fee.includedInPlatformFee!==true&&
  (fee.reference==null||lower(fee.reference)===lower(proof.transactionHash))&&
  typeof observed.feeWei==='string'&&/^(0|[1-9]\d{0,77})$/.exec(observed.feeWei)?.[0]===observed.feeWei&&
  units(fee.amount,'display',18)?.toString()===observed.feeWei;
}

function matchesWalletTokenSend(row,proof,amount,receipt){
 const wallet=lower(row.from),recipient=lower(row.to),token=lower(row.tokenContract);
 if(new Set([zeroAddress,wallet,recipient,token]).size!==4||!matchesReceipt(proof,receipt,deviceReceiptFields)||
    !address(receipt.from)||[zeroAddress,wallet,recipient,token].includes(lower(receipt.from))||
    lower(receipt.to)!==wallet||receipt.valueWei!=='0'||!matchesTokenLog(row,proof,amount,receipt))return false;
 const execution=receipt.deviceExecution;
 if(!logInReceipt(execution,proof,deviceLogFields)||lower(execution.address)!==wallet||execution.topics.length!==2||
    lower(execution.topics[0])!==deviceExecutionTopic||lower(execution.topics[1])!=='0x'+addressWord(token)||
    execution.valueWei!=='0'||typeof execution.deviceNonce!=='string'||
    /^(0|[1-9]\d{0,77})$/.exec(execution.deviceNonce)?.[0]!==execution.deviceNonce||BigInt(execution.deviceNonce)>=(1n<<256n)||
    execution.logIndex<=receipt.transferLogs[0].logIndex)return false;
 const input=lower(receipt.callPrefix);
 // The protected reader projects canonical executeDevice calldata and its
 // full length after dropping only the final 64 signature bytes. It decodes
 // the DeviceExecuted event into the typed fields verified above.
 if(receipt.calldataBytes!==388||typeof input!=='string'||/^0x8e6cb5aa[0-9a-f]{640}$/.exec(input)?.[0]!==input||
    receipt.blockTimeMs%1000!==0)return false;
 const body=input.slice(10);
 const deadline=BigInt('0x'+body.slice(192,256)),blockTime=BigInt(receipt.blockTimeMs/1000);
 const head=addressWord(token)+word(0)+word(160)+word(deadline)+word(288);
 const transfer=tokenTransferCall(row,amount);
 return deadline>blockTime&&deadline-blockTime<=60n&&body===head+word(68)+transfer.padEnd(192,'0')+word(64);
}

// The protected reader must derive all value effects from the successful
// execution trace. A wallet event or a successful outer receipt alone is
// insufficient. Fee attribution for a relayed transaction is separate.
function matchesWalletSend(row,proof,amount,receipt,observed){
 const wallet=lower(row.from),recipient=lower(row.to);
 if(wallet===zeroAddress||recipient===zeroAddress||
    !fields(receipt,receiptFields+',valueWei')||receipt.chainId!==proof.chainId||
    lower(receipt.transactionHash)!==lower(proof.transactionHash)||
    lower(receipt.blockHash)!==lower(proof.blockHash)||receipt.blockNumber!==proof.blockNumber||
    receipt.status!==1||lower(receipt.to)!==wallet||receipt.valueWei!=='0'||
    !fields(observed,executionFields)||observed.chainId!==proof.chainId||
    lower(observed.transactionHash)!==lower(proof.transactionHash)||
    lower(observed.blockHash)!==lower(proof.blockHash)||observed.blockNumber!==proof.blockNumber||
    !integer(observed.blockTimeMs)||proof.confirmedAt!==undefined&&proof.confirmedAt!==observed.blockTimeMs||
    observed.status!==1||lower(observed.to)!==wallet||observed.valueWei!=='0'||
    !address(observed.from)||lower(receipt.from)!==lower(observed.from)||
    receipt.blockTimeMs!==observed.blockTimeMs||[zeroAddress,wallet,recipient].includes(lower(observed.from))||
    !Array.isArray(observed.effects)||observed.effects.length!==1)return false;
 const [effect]=observed.effects;
 return fields(effect,'depth,from,input,opcode,recipientCode,status,to,valueWei')&&
  effect.depth===1&&effect.opcode==='CALL'&&effect.status===1&&
  lower(effect.from)===wallet&&lower(effect.to)===recipient&&
  effect.input==='0x'&&effect.recipientCode==='0x'&&effect.valueWei===amount.toString();
}

export class EvmTransferHistoryVerifier{
 #chain;#wallet;#tokens;#execution;#swaps;

 constructor(chain,wallet,tokenRegistry,walletExecution,uniswapSwaps){
  if(chain===wallet||tokenRegistry===chain||tokenRegistry===wallet||
     walletExecution!==undefined&&[chain,wallet,tokenRegistry].includes(walletExecution)||
     uniswapSwaps!==undefined&&[chain,wallet,tokenRegistry,walletExecution].includes(uniswapSwaps))deny();
  this.#chain=pinGateway(chain,['readTransfer','readCanonicalBlock'],code);
  this.#wallet=pinGateway(wallet,['ownsAddress'],code);
  this.#tokens=tokenRegistry===undefined?null:pinGateway(tokenRegistry,['readToken'],code);
  this.#execution=walletExecution===undefined?null:pinGateway(walletExecution,['readNativeSend'],code);
  this.#swaps=uniswapSwaps===undefined?null:pinGateway(uniswapSwaps,['verifySwap'],code);
 }

 async verifyBatch(input){
  const operation=new I_MortalBoundedOperation();
  try{
   const challenge=publicReply(input);
   if(!fields(challenge,'caller,claims,nonce,page')||typeof challenge.nonce!=='string'||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(challenge.nonce)||
      !integer(challenge.page)||challenge.page<1||challenge.page>1000||
      !Array.isArray(challenge.claims)||!challenge.claims.length||challenge.claims.length>50)deny();
   const owner=I_MortalCallerIdentity(challenge.caller),seen=new Set();
   const claims=challenge.claims.map(claim=>{
    if(!fields(claim,'record,recordDigest'))deny();
    const record=transactionRecord(claim.record);
    if(digest(record)!==claim.recordDigest||seen.has(record.id))deny();
    seen.add(record.id);
    return {record,recordDigest:claim.recordDigest};
   });
   const invoke=async(port,method,...args)=>{
    const {value}=await operation.wait(()=>port.invoke(method,...args));
    return publicReply(value);
   };
   const finalized=async proof=>{
    const block=await invoke(this.#chain,'readCanonicalBlock',Object.freeze({chainId:proof.chainId,blockNumber:proof.blockNumber}));
    return fields(block,'blockHash,blockNumber,chainId,finalizedThrough')&&block.chainId===proof.chainId&&
     block.blockNumber===proof.blockNumber&&lower(block.blockHash)===lower(proof.blockHash)&&
     integer(block.finalizedThrough)&&block.finalizedThrough>=proof.blockNumber;
   };
   const owns=({proof,ownerAddress})=>invoke(this.#wallet,'ownsAddress',owner,Object.freeze({chainId:proof.chainId,address:ownerAddress}));
   const verifiedRecordDigests=[];
   for(const {record,recordDigest} of claims){
    const swap=this.#swaps&&uniswapV3SwapScope(record);
    if(swap){
     if(await finalized(swap.proof)&&await owns(swap)===true&&await invoke(this.#swaps,'verifySwap',record)===true&&
        await finalized(swap.proof))
      verifiedRecordDigests.push(recordDigest);
     continue;
    }
    const scope=transferScope(record);
    if(!scope)continue;
    const {proof,ownerAddress}=scope;
    const token=record.tokenContract;
    const tokenQuery=token&&Object.freeze({chainId:proof.chainId,contract:lower(token)});
    let metadata;
    if(token){
     if(!this.#tokens)continue;
     metadata=await invoke(this.#tokens,'readToken',tokenQuery);
     if(!fields(metadata,'chainId,contract,decimals,symbol')||metadata.chainId!==proof.chainId||
        lower(metadata.contract)!==tokenQuery.contract||metadata.symbol!==record.asset||
        !integer(metadata.decimals)||metadata.decimals>30)continue;
    }
    const amount=units(record.amount,record.amountFormat,metadata?.decimals??18);
    if(amount===null||amount<=0n||amount>=(1n<<256n))continue;
    const lookup=Object.freeze({chainId:proof.chainId,transactionHash:lower(proof.transactionHash)});
    const observed=await invoke(this.#chain,'readTransfer',lookup);
    if(!matchesTransfer(record,proof,amount,observed)){
     if(record.fees.some(fee=>['charged','refunded'].includes(fee.status)))continue;
     const manualSend=record.type==='send'&&record.origin==='manual';
     if(token){
      const externalReceive=record.type==='receive'&&record.origin==='external';
      if(!manualSend&&!externalReceive||!matchesWalletTokenSend(record,proof,amount,observed))continue;
     }else{
      if(!manualSend||!this.#execution)continue;
      const execution=await invoke(this.#execution,'readNativeSend',lookup);
      if(!matchesWalletSend(record,proof,amount,observed,execution))continue;
     }
    }
    if(!await finalized(proof))continue;
    if(token&&digest(metadata)!==digest(await invoke(this.#tokens,'readToken',tokenQuery)))continue;
    if(await owns(scope)===true)
     verifiedRecordDigests.push(recordDigest);
   }
   this.#chain.current();
   this.#wallet.current();
   this.#tokens?.current();
   this.#execution?.current();
   this.#swaps?.current();
   operation.assertCurrent();
   return {challengeDigest:digest(challenge),verifiedRecordDigests};
  }catch{deny();}
  finally{operation.retire();}
 }
}
