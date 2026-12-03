// Read-only direct ERC-20 receipt projection. The history verifier still
// checks the token registry, wallet ownership and canonical finality.
import {transactionExplorer} from '../../account-authentication-host/wwwroot/transaction-explorer.mjs';
import {decodeWireHistoryInclusion,decodeWireHistoryLog,exactWireHex,snapshotWireRecord,snapshotWireTuple} from './I_Mortal-evm-history-wire.mjs';
import {publicReply} from './public-native-reply.mjs';

const deny=()=>{throw Error('DIRECT_TOKEN_WIRE_RECEIPT_REQUIRED');};
const transferTopic='0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const zeroAddress='0x'+'0'.repeat(40);
const topic=value=>'0x'+value.slice(2).padStart(64,'0');

export function projectDirectTokenReceipt(query,transaction,receipt,block){
 try{
  const wanted=snapshotWireRecord(query,['chainId','transactionHash']);
  if(wanted.chainId==='solana:mainnet'||!transactionExplorer(wanted))deny();
  const {tx,result,inclusion,settled}=decodeWireHistoryInclusion(wanted,transaction,receipt,block,['input'],[]);
  const input=exactWireHex(tx.input,/^0xa9059cbb0{24}[0-9a-f]{104}$/i);
  const recipient='0x'+input.slice(34,74),amount='0x'+input.slice(74);
  if(new Set([zeroAddress,settled.from,settled.to,recipient]).size!==4||BigInt(amount)===0n)deny();
  const [log]=snapshotWireTuple(result.logs,1);
  const transfer=decodeWireHistoryLog(log,inclusion,3);
  const data=exactWireHex(transfer.data,/^0x[0-9a-f]{64}$/i);
  if(transfer.address!==settled.to||transfer.topics[0]!==transferTopic||transfer.topics[1]!==topic(settled.from)||
     transfer.topics[2]!==topic(recipient)||data!==amount)deny();
  return publicReply({...settled,input,transferLogs:[{...transfer,data}]});
 }catch{deny();}
}
