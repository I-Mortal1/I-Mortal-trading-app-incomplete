// Pending live reader admission. Ordinary type-2 ETH transfers without contract execution.
import {arbitrumNitroFirstBlock,decodeOpStackOperatorFee,decodeWireHistoryInclusion,isArbitrumNitroHistoryChain,isOpStackNativeHistoryChain,snapshotWireRecord,snapshotWireTuple,wireQuantity} from './I_Mortal-evm-history-wire.mjs';
import {publicReply} from './public-native-reply.mjs';

const deny=()=>{throw Error('DIRECT_ETH_WIRE_RECEIPT_REQUIRED');};
const zeroAddress='0x'+'0'.repeat(40);

export function directEthReceiptFeeFields(chainId){
 const common=['type','gasUsed','effectiveGasPrice'];
 if(chainId==='1'||chainId==='11155111')return common;
 if(isOpStackNativeHistoryChain(chainId))return [...common,'l1Fee'];
 if(isArbitrumNitroHistoryChain(chainId))return [...common,'gasUsedForL1'];
 return null;
}

export function projectDirectEthReceipt(query,transaction,receipt,block,recipientCode,operatorEvidence){
 try{
  const wanted=snapshotWireRecord(query,['chainId','transactionHash']);
  const opStack=isOpStackNativeHistoryChain(wanted.chainId),arbitrum=isArbitrumNitroHistoryChain(wanted.chainId);
  const feeFields=directEthReceiptFeeFields(wanted.chainId);
  if(!feeFields||recipientCode!=='0x'||!opStack&&operatorEvidence!==undefined)deny();
  const {tx,result,settled}=decodeWireHistoryInclusion(wanted,transaction,receipt,block,
   ['input','type'],feeFields,{nativeValue:true});
  const gas=wireQuantity(result.gasUsed),price=wireQuantity(result.effectiveGasPrice);
  const postingGas=arbitrum?wireQuantity(result.gasUsedForL1):0n;
  if(tx.input!=='0x'||tx.type!=='0x2'||result.type!=='0x2'||new Set([zeroAddress,settled.from,settled.to]).size!==3||
     gas-postingGas!==21000n||gas>=(1n<<64n)||price===0n||
     wanted.chainId==='42161'&&settled.blockNumber<arbitrumNitroFirstBlock)deny();
  snapshotWireTuple(result.logs,0);
  let fee=gas*price;
  let networkFeeBreakdown;
  if(opStack){
   const {chainId,blockHash,blockNumber}=settled;
   const operator=decodeOpStackOperatorFee(operatorEvidence,{chainId,blockHash,blockNumber,gasUsed:'21000'});
   if(operator===null)deny();
   const l1=wireQuantity(result.l1Fee);
   networkFeeBreakdown={executionWei:fee.toString(),l1DataWei:l1.toString(),operatorWei:operator.toString()};
   fee+=l1+operator;
  }else if(arbitrum){
   // Nitro reports the posting cost in L2 gas units and includes it in gasUsed.
   networkFeeBreakdown={executionWei:((gas-postingGas)*price).toString(),l1DataWei:(postingGas*price).toString()};
  }
  if(fee>=(1n<<256n))deny();
  return publicReply({...settled,input:'0x',recipientCode,feeWei:fee.toString(),...(networkFeeBreakdown?{networkFeeBreakdown}:{})});
 }catch{deny();}
}
