// Protected reader boundary. Input consists of selected JSON-RPC fields from
// an independently authenticated transaction, receipt and inclusion block.
// This projection does not establish RPC trust or chain finality.
import {transactionExplorer} from '../../account-authentication-host/wwwroot/transaction-explorer.mjs';
import {decodeWireHistoryInclusion,decodeWireHistoryLog,exactWireHex,snapshotWireRecord,snapshotWireTuple} from './I_Mortal-evm-history-wire.mjs';
import {publicReply} from './public-native-reply.mjs';

const deny=()=>{throw Error('DEVICE_WALLET_TOKEN_RECEIPT_REQUIRED');};
const transferTopic='0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const executionTopic='0x33e3e57dafbcaa9d67e3e29d9d71d667f3803457e8a65826d9fbd828d8b312c5';
export function projectDeviceWalletTokenReceipt(query,transaction,receipt,block){
 try{
  const wanted=snapshotWireRecord(query,['chainId','transactionHash']);
  if(wanted.chainId==='solana:mainnet'||!transactionExplorer(wanted))deny();
  const {tx,result,inclusion,settled}=decodeWireHistoryInclusion(wanted,transaction,receipt,block,['input'],[]);
  const call=exactWireHex(tx.input,/^0x8e6cb5aa[0-9a-f]{768}$/i);
  const [transfer,execution]=snapshotWireTuple(result.logs,2);
  const tokenLog=decodeWireHistoryLog(transfer,inclusion,3);
  tokenLog.data=exactWireHex(tokenLog.data,/^0x[0-9a-f]{64}$/i);
  const {data,...deviceLog}=decodeWireHistoryLog(execution,inclusion,2);
  const executedData=exactWireHex(data,/^0x0{64}[0-9a-f]{64}$/i);
  if(tokenLog.topics[0]!==transferTopic||deviceLog.topics[0]!==executionTopic||
     deviceLog.address!==settled.to||deviceLog.topics[1]!=='0x'+tokenLog.address.slice(2).padStart(64,'0')||
     tokenLog.topics[1]!=='0x'+settled.to.slice(2).padStart(64,'0')||deviceLog.logIndex<=tokenLog.logIndex)deny();
  return publicReply({...settled,callPrefix:call.slice(0,-128),calldataBytes:(call.length-2)/2,transferLogs:[tokenLog],
   deviceExecution:{...deviceLog,valueWei:'0',deviceNonce:BigInt('0x'+executedData.slice(66)).toString()},
  });
 }catch{deny();}
}
