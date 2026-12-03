// Protected reader boundary for the single-pool ERC-20 settlement profile.
import {types} from 'node:util';
import {transactionExplorer} from '../../account-authentication-host/wwwroot/transaction-explorer.mjs';
import {decodeWireHistoryInclusion,decodeWireHistoryLog,exactWireHex,isOpStackSwapHistoryChain,snapshotWireRecord,snapshotWireTuple,wireQuantity} from './I_Mortal-evm-history-wire.mjs';
import {publicReply} from './public-native-reply.mjs';

const deny=()=>{throw Error('UNISWAP_V3_WIRE_RECEIPT_REQUIRED');};
const transferTopic='0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const swapTopic='0xc42079f94a6350d7e6235f29174924f928cc2ac818eb64fed8004e115fbcca67';
const feeFields=new Map([
 ['1',['effectiveGasPrice','gasUsed']],
 ['56',['effectiveGasPrice','gasUsed']],
 ['137',['effectiveGasPrice','gasUsed']],
 ['143',['effectiveGasPrice','gasUsed']],
 ['324',['effectiveGasPrice','gasUsed']],
 ['4217',['feePayer','feeToken']],
 ['4663',['effectiveGasPrice','gasUsed','gasUsedForL1']],
 ['5042',['effectiveGasPrice','gasUsed']],
 ['42161',['effectiveGasPrice','gasUsed','gasUsedForL1']],
 ['43114',['effectiveGasPrice','gasUsed']],
 ['59144',['effectiveGasPrice','gasUsed']],
 ['99901',['effectiveGasPrice','gasUsed','gasUsedForL1']],
]);
export const uniswapV3ReceiptFeeFields=chainId=>isOpStackSwapHistoryChain(chainId)?
 ['effectiveGasPrice','gasUsed','l1Fee']:[...(feeFields.get(chainId)??[])];
export const uniswapV3TransactionFeeFields=chainId=>['143','43114'].includes(chainId)?['gas']:[];

export function projectUniswapV3SwapReceipt(query,transaction,receipt,block){
 try{
  const wanted=snapshotWireRecord(query,['chainId','transactionHash']);
  if(!transactionExplorer(wanted))deny();
  const fee=uniswapV3ReceiptFeeFields(wanted.chainId);
  const tempo=wanted.chainId==='4217';
  // These previously fee-free profiles may still prove amounts without gas.
  // If either gas field is present, both must pass the exact wire decoder.
  const withoutOptionalGas=['56','137','43114'].includes(wanted.chainId)&&receipt&&typeof receipt==='object'&&!types.isProxy(receipt)&&
   fee.every(name=>!Object.hasOwn(receipt,name));
  const feeProof=withoutOptionalGas?[]:fee;
  const transactionFeeFields=feeProof.length?uniswapV3TransactionFeeFields(wanted.chainId):[];
  const {tx,result,inclusion,settled}=decodeWireHistoryInclusion(wanted,transaction,receipt,block,
   ['type',...transactionFeeFields],['type',...feeProof]);
  const type=wireQuantity(tx.type);
  if(type!==wireQuantity(result.type)||type>127n||feeProof.length&&type!==2n)deny();
  const logs=snapshotWireTuple(result.logs,tempo?4:3).map((raw,index)=>{
   const log=decodeWireHistoryLog(raw,inclusion,3),swap=index===2;
   if(log.topics[0]!== (swap?swapTopic:transferTopic))deny();
   return {...log,data:exactWireHex(log.data,swap?/^0x[0-9a-f]{320}$/i:/^0x[0-9a-f]{64}$/i)};
  });
  if(logs.some((log,index)=>index>0&&logs[index-1].logIndex>=log.logIndex))deny();
  if(tempo){
   const feePayer=exactWireHex(result.feePayer,/^0x[0-9a-f]{40}$/i);
   const feeToken=exactWireHex(result.feeToken,/^0x20c000000000000000000000[0-9a-f]{16}$/i);
   return publicReply({...settled,logs,tempoFee:{feePayer,feeToken}});
  }
  if(!feeProof.length)return publicReply({...settled,logs});
  const gas={transactionType:Number(type),effectiveGasPriceWei:wireQuantity(result.effectiveGasPrice).toString(),
   gasUsed:wireQuantity(result.gasUsed).toString()};
  if(fee.includes('l1Fee'))gas.l1FeeWei=wireQuantity(result.l1Fee).toString();
  if(fee.includes('gasUsedForL1'))gas.gasUsedForL1=wireQuantity(result.gasUsedForL1).toString();
  if(transactionFeeFields.length)gas.gasLimit=wireQuantity(tx.gas).toString();
  return publicReply({...settled,logs,gas});
 }catch{deny();}
}
