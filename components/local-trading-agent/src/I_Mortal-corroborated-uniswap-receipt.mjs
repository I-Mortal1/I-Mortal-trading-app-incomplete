// Pending protected-host selection. Each source needs independent admission
// and must read the canonical block by height and its finalized head.
import {transactionExplorer} from '../../account-authentication-host/wwwroot/transaction-explorer.mjs';
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {exactWireHex,snapshotWireRecord} from './I_Mortal-evm-history-wire.mjs';
import {digest} from './I_Mortal-public-canonical.mjs';
import {projectUniswapV3SwapReceipt} from './I_Mortal-uniswap-v3-wire-receipt.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {publicReply} from './public-native-reply.mjs';

const error='CORROBORATED_UNISWAP_RECEIPT_REQUIRED';
const methods=['readSwapHistory','readCanonicalBlock'];
const deny=()=>{throw Error(error);};
const hash=value=>exactWireHex(value,/^0x[0-9a-f]{64}$/i);
const transferError='CORROBORATED_EVM_TRANSFER_REQUIRED';
const denyTransfer=()=>{throw Error(transferError);};
const height=value=>Number.isSafeInteger(value)&&value>=0;
const evmScope=(chainId,transactionHash)=>chainId!=='solana:mainnet'&&transactionExplorer({chainId,transactionHash});

async function observedBlock(operation,source,query){
 const {value}=await operation.wait(()=>source.invoke('readCanonicalBlock',query));
 const block=snapshotWireRecord(value,['chainId','blockNumber','blockHash','finalizedThrough']);
 if(block.chainId!==query.chainId||block.blockNumber!==query.blockNumber||
    !height(block.finalizedThrough)||block.finalizedThrough<query.blockNumber)deny();
 return {...block,blockHash:hash(block.blockHash)};
}

export class CorroboratedUniswapV3ReceiptReader{
 #source;#witness;

 constructor(source,witness){
  if(source===witness)deny();
  this.#source=pinGateway(source,methods,error);
  this.#witness=pinGateway(witness,methods,error);
 }

 async readSwapReceipt(input){
  const operation=new I_MortalBoundedOperation();
  try{
   const {chainId,transactionHash}=snapshotWireRecord(input,['chainId','transactionHash']);
   const query=Object.freeze({chainId,transactionHash:hash(transactionHash)});
   if(!evmScope(chainId,query.transactionHash))deny();
   const invoke=async(source,method,scope)=>(await operation.wait(()=>source.invoke(method,scope))).value;
   const project=async source=>{
    const {transaction,receipt,block}=snapshotWireRecord(await invoke(source,'readSwapHistory',query),
     ['transaction','receipt','block']);
    return projectUniswapV3SwapReceipt(query,transaction,receipt,block);
   };
   const [observed,witnessed]=await Promise.all([project(this.#source),project(this.#witness)]);
   if(digest(observed)!==digest(witnessed))deny();
   const blockQuery=Object.freeze({chainId,blockNumber:observed.blockNumber});
   const blocks=await Promise.all([observedBlock(operation,this.#source,blockQuery),observedBlock(operation,this.#witness,blockQuery)]);
   if(blocks.some(block=>block.blockHash!==observed.blockHash))deny();
   this.#source.current();
   this.#witness.current();
   operation.assertCurrent();
   return observed;
  }catch{deny();}
  finally{operation.retire();}
 }
}

export class CorroboratedEvmTransferReader{
 #source;#witness;

 constructor(source,witness){
  if(source===witness)denyTransfer();
  const methods=['readTransfer','readCanonicalBlock'];
  this.#source=pinGateway(source,methods,transferError);
  this.#witness=pinGateway(witness,methods,transferError);
 }

 async #agreedBlock(operation,query){
  const [source,witness]=await Promise.all([observedBlock(operation,this.#source,query),observedBlock(operation,this.#witness,query)]);
  if(source.blockHash!==witness.blockHash)denyTransfer();
  return {...source,finalizedThrough:Math.min(source.finalizedThrough,witness.finalizedThrough)};
 }

 async readCanonicalBlock(input){
  const operation=new I_MortalBoundedOperation();
  try{
   const query=Object.freeze(snapshotWireRecord(input,['chainId','blockNumber']));
   if(!height(query.blockNumber)||!evmScope(query.chainId,'0x'+'0'.repeat(64)))denyTransfer();
   const block=await this.#agreedBlock(operation,query);
   this.#source.current();
   this.#witness.current();
   operation.assertCurrent();
   return block;
  }catch{denyTransfer();}
  finally{operation.retire();}
 }

 async readTransfer(input){
  const operation=new I_MortalBoundedOperation();
  try{
   const {chainId,transactionHash}=snapshotWireRecord(input,['chainId','transactionHash']);
   const query=Object.freeze({chainId,transactionHash:hash(transactionHash)});
   if(!evmScope(chainId,query.transactionHash))denyTransfer();
   const observe=async source=>publicReply((await operation.wait(()=>source.invoke('readTransfer',query))).value);
   const [source,witness]=await Promise.all([observe(this.#source),observe(this.#witness)]);
   if(digest(source)!==digest(witness))denyTransfer();
   if(source!==null){
    if(source.chainId!==chainId||hash(source.transactionHash)!==query.transactionHash||!height(source.blockNumber)||source.status!==1)denyTransfer();
    const block=await this.#agreedBlock(operation,Object.freeze({chainId,blockNumber:source.blockNumber}));
    if(block.blockHash!==hash(source.blockHash))denyTransfer();
   }
   this.#source.current();
   this.#witness.current();
   operation.assertCurrent();
   return source;
  }catch{denyTransfer();}
  finally{operation.retire();}
 }
}
