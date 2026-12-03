// Pending protected-host selection. The transport is independently admitted
// for this chain and RPC peer. This module never selects endpoints or credentials.
import {randomUUID} from 'node:crypto';
import {types} from 'node:util';
import {transactionExplorer} from '../../account-authentication-host/wwwroot/transaction-explorer.mjs';
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {projectDeviceWalletTokenReceipt} from './I_Mortal-device-wallet-token-receipt.mjs';
import {directEthReceiptFeeFields,projectDirectEthReceipt} from './I_Mortal-direct-eth-wire-receipt.mjs';
import {projectDirectTokenReceipt} from './I_Mortal-direct-token-wire-receipt.mjs';
import {arbitrumNitroFirstBlock,exactWireHex,isArbitrumNitroHistoryChain,isOpStackNativeHistoryChain,snapshotHistoryTransactionRoster,snapshotWireRecord,snapshotWireTuple,wireQuantity} from './I_Mortal-evm-history-wire.mjs';
import {uniswapV3ReceiptFeeFields,uniswapV3TransactionFeeFields} from './I_Mortal-uniswap-v3-wire-receipt.mjs';
import {pinGateway} from './pinned-gateway.mjs';

const error='UNISWAP_HISTORY_RPC_REQUIRED';
const deny=()=>{throw Error(error);};
const hash=value=>exactWireHex(value,/^0x[0-9a-f]{64}$/i);
const address=value=>{
 const normalized=exactWireHex(value,/^0x[0-9a-f]{40}$/i);
 if(/^0x0{40}$/.test(normalized))deny();
 return normalized;
};
const abiWord=value=>exactWireHex(value,/^0x[0-9a-f]{64}$/i);
const abiAddress=value=>{
 const word=abiWord(value);
 if(!/^0x0{24}/.test(word))deny();
 return address('0x'+word.slice(26));
};
const supported=chainId=>chainId!=='solana:mainnet'&&!!transactionExplorer({chainId,transactionHash:'0x'+'0'.repeat(64)});
const blockFields=['hash','number','timestamp'];
const txFields=['blockHash','blockNumber','chainId','from','hash','to','type','value'];
const includedReceiptFields=['blockHash','blockNumber','from','logs','status','to','transactionHash'];
const logFields=['address','blockHash','blockNumber','data','logIndex','removed','topics','transactionHash'];
const safe=BigInt(Number.MAX_SAFE_INTEGER);
const implementationSlot='0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';
const beaconSlot='0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50';

// Common RPC replies contain additional fields, including transaction
// signature values. Select data descriptors only and never copy their extras.
function select(value,names,optional=[]){
 if(!value||typeof value!=='object'||types.isProxy(value)||![null,Object.prototype].includes(Object.getPrototypeOf(value)))deny();
 const keys=Reflect.ownKeys(value);
 if(keys.length>64||keys.some(key=>typeof key!=='string'))deny();
 const selected=Object.fromEntries(names.map(name=>{
  const d=Object.getOwnPropertyDescriptor(value,name);
  if(!d?.enumerable||!Object.hasOwn(d,'value'))deny();
  return [name,d.value];
 }));
 for(const name of optional){
  const d=Object.getOwnPropertyDescriptor(value,name);
  if(d?.enumerable&&Object.hasOwn(d,'value'))selected[name]=d.value;
 }
 return selected;
}

export class UniswapHistoryRpcSource{
 #chain;#rpc;#codeInspector;#operatorFees;#operatorMethod;

 constructor(chainId,transport,codeInspector,operatorFees){
  if(!supported(chainId)||codeInspector===transport||operatorFees!==undefined&&
     (!isOpStackNativeHistoryChain(chainId)||operatorFees===transport||operatorFees===codeInspector))deny();
  this.#chain=chainId;
  this.#rpc=pinGateway(transport,['exchange'],error);
  this.#codeInspector=codeInspector===undefined?null:pinGateway(codeInspector,['readEffectiveCode'],error);
  this.#operatorMethod=chainId==='8453'?'readBaseOperatorFee':'readOpStackOperatorFee';
  this.#operatorFees=operatorFees===undefined?null:pinGateway(operatorFees,[this.#operatorMethod],error);
 }

 async #request(operation,method,params){
  const id=randomUUID();
  const request=Object.freeze({jsonrpc:'2.0',id,method,params:Object.freeze(params)});
  const {value}=await operation.wait(()=>this.#rpc.invoke('exchange',request));
  const response=snapshotWireRecord(value,['jsonrpc','id','result']);
  if(response.jsonrpc!=='2.0'||response.id!==id)deny();
  return {result:response.result};
 }

 async #requireChain(operation){
  const {result}=await this.#request(operation,'eth_chainId',[]);
  if(wireQuantity(result).toString()!==this.#chain)deny();
 }

 async #block(operation,height){
  const {result}=await this.#request(operation,'eth_getBlockByNumber',[height,false]);
  return select(result,blockFields);
 }

 async #historicalCodeRead(input,read){
  const operation=new I_MortalBoundedOperation();
  try{
   const scope=snapshotWireRecord(input,['chainId','blockHash','blockNumber','address']);
   if(scope.chainId!==this.#chain||!Number.isSafeInteger(scope.blockNumber)||scope.blockNumber<0)deny();
   scope.address=address(scope.address);
   scope.blockHash=hash(scope.blockHash);
   const atBlock=Object.freeze({blockHash:scope.blockHash,requireCanonical:true});
   const requireBlock=async()=>{
    const block=await this.#block(operation,'0x'+scope.blockNumber.toString(16));
    if(hash(block.hash)!==scope.blockHash||wireQuantity(block.number)!==BigInt(scope.blockNumber))deny();
   };
   await this.#requireChain(operation);
   await requireBlock();
   const result=await read(operation,scope.address,atBlock);
   await requireBlock();
   await this.#requireChain(operation);
   operation.assertCurrent();
   return {...scope,...result};
  }catch{deny();}
  finally{operation.retire();}
 }

 async readCodeAt(input){
  return this.#historicalCodeRead(input,async(operation,contract,atBlock)=>{
   const {result}=await this.#request(operation,'eth_getCode',[contract,atBlock]);
   if(typeof result!=='string'||result.length>262146||result.length<4||result.length%2!==0)deny();
   return {code:exactWireHex(result,/^0x[0-9a-f]+$/i)};
  });
 }

 async readProxySlotsAt(input){
  return this.#historicalCodeRead(input,async(operation,contract,atBlock)=>{
   const read=async slot=>abiWord((await this.#request(operation,'eth_getStorageAt',[contract,slot,atBlock])).result);
   const [implementation,beacon]=await Promise.all([read(implementationSlot),read(beaconSlot)]);
   return {implementation,beacon};
  });
 }

 async inspectV3Pool(input){
  const operation=new I_MortalBoundedOperation();
  try{
   const {chainId,blockHash,blockNumber,pool,router,factory,fee,token0,token1}=snapshotWireRecord(input,
    ['chainId','blockHash','blockNumber','pool','router','factory','fee','token0','token1']);
   if(!this.#codeInspector||chainId!==this.#chain||!Number.isSafeInteger(blockNumber)||blockNumber<0||
      !Number.isSafeInteger(fee)||fee<0||fee>=1000000)deny();
   const addresses={pool:address(pool),router:address(router),factory:address(factory),token0:address(token0),token1:address(token1)};
   if(new Set(Object.values(addresses)).size!==5||addresses.token0>=addresses.token1)deny();
   const inclusion={chainId,blockNumber,blockHash:hash(blockHash)};
   const atBlock=Object.freeze({blockHash:inclusion.blockHash,requireCanonical:true});
   const requireBlock=async()=>{
    const block=await this.#block(operation,'0x'+blockNumber.toString(16));
    if(hash(block.hash)!==inclusion.blockHash||wireQuantity(block.number)!==BigInt(blockNumber))deny();
   };
   const call=async(to,data)=>(await this.#request(operation,'eth_call',[Object.freeze({to,data}),atBlock])).result;
   await this.#requireChain(operation);
   await requireBlock();
   const getPool='0x1698ee82'+[addresses.token0.slice(2),addresses.token1.slice(2),fee.toString(16)]
    .map(value=>value.padStart(64,'0')).join('');
   const [factoryReply,token0Reply,token1Reply,feeReply,factoryPoolReply]=await Promise.all([
    call(addresses.pool,'0xc45a0155'),call(addresses.pool,'0x0dfe1681'),call(addresses.pool,'0xd21220a7'),
    call(addresses.pool,'0xddca3f43'),call(addresses.factory,getPool),
   ]);
   const factoryPool=abiAddress(factoryPoolReply);
   if(abiAddress(factoryReply)!==addresses.factory||abiAddress(token0Reply)!==addresses.token0||
      abiAddress(token1Reply)!==addresses.token1||BigInt(abiWord(feeReply))!==BigInt(fee)||factoryPool!==addresses.pool)deny();
   const decimals=async token=>{
    const count=BigInt(abiWord(await call(token,'0x313ce567')));
    if(count>30n)deny();
    return Number(count);
   };
   const [token0Decimals,token1Decimals]=await Promise.all([decimals(addresses.token0),decimals(addresses.token1)]);
   const codeIdentities=Object.fromEntries(await Promise.all(Object.entries(addresses).map(async([name,value])=>{
    const scope=Object.freeze({...inclusion,address:value});
    const {value:observation}=await operation.wait(()=>this.#codeInspector.invoke('readEffectiveCode',scope));
    const result=snapshotWireRecord(observation,['chainId','blockNumber','blockHash','address','runtimeHash','implementationHash']);
    if(result.chainId!==scope.chainId||result.blockNumber!==scope.blockNumber||hash(result.blockHash)!==scope.blockHash||
       address(result.address)!==scope.address)deny();
    return [name,{runtimeHash:hash(result.runtimeHash),
     implementationHash:result.implementationHash===null?null:hash(result.implementationHash)}];
   })));
   await requireBlock();
   await this.#requireChain(operation);
   this.#codeInspector.current();
   operation.assertCurrent();
   return {...inclusion,...addresses,fee,factoryPool,token0Decimals,token1Decimals,codeIdentities};
  }catch{deny();}
  finally{operation.retire();}
 }

 async #includedTransaction(operation,input,transactionFields,receiptFields,nativeReceiptFields=[]){
  const {chainId,transactionHash}=snapshotWireRecord(input,['chainId','transactionHash']);
  const requested=hash(transactionHash);
  if(chainId!==this.#chain)deny();
  await this.#requireChain(operation);
  const [transaction,receipt]=await Promise.all([
   this.#request(operation,'eth_getTransactionByHash',[requested]).then(({result})=>{
    const tx=select(result,transactionFields);
    return nativeReceiptFields.length&&tx.input==='0x'?{...tx,...select(result,['type'])}:tx;
   }),
   this.#request(operation,'eth_getTransactionReceipt',[requested]).then(({result})=>select(result,receiptFields,nativeReceiptFields)),
  ]);
  const height=wireQuantity(receipt.blockNumber),blockHash=hash(receipt.blockHash);
  if(height>safe||hash(transaction.hash)!==requested||hash(receipt.transactionHash)!==requested||
     wireQuantity(transaction.chainId).toString()!==chainId||wireQuantity(transaction.blockNumber)!==height||
     hash(transaction.blockHash)!==blockHash)deny();
  return {query:Object.freeze({chainId,transactionHash:requested}),transaction,receipt,height,blockHash};
 }

 async #includedBlock(operation,{receipt,height,blockHash}){
  const block=await this.#block(operation,receipt.blockNumber);
  if(wireQuantity(block.number)!==height||hash(block.hash)!==blockHash)deny();
  await this.#requireChain(operation);
  operation.assertCurrent();
  return block;
 }

 async readTransfer(input){
  const operation=new I_MortalBoundedOperation();
  try{
   const fields=txFields.filter(field=>field!=='type').concat('input');
   const nativeReceiptFields=isOpStackNativeHistoryChain(this.#chain)&&!this.#operatorFees?null:directEthReceiptFeeFields(this.#chain);
   const included=await this.#includedTransaction(operation,input,fields,includedReceiptFields,nativeReceiptFields??[]);
   const {query,transaction,receipt}=included,call=transaction.input;
   if(typeof call!=='string')deny();
   if(nativeReceiptFields&&call==='0x'){
    if(this.#chain==='42161'&&included.height<BigInt(arbitrumNitroFirstBlock))return null;
    // Native transfers require their complete fee evidence; token projections
    // never depend on these fields or on the operator-fee reader.
    const {type,gasUsed,gasUsedForL1}=select(receipt,nativeReceiptFields);
    const postingGas=isArbitrumNitroHistoryChain(this.#chain)?wireQuantity(gasUsedForL1):0n;
    if(transaction.type!=='0x2'||type!=='0x2'||
       wireQuantity(gasUsed)-postingGas!==21000n)return null;
    snapshotWireTuple(receipt.logs,0);
    const atBlock=Object.freeze({blockHash:included.blockHash,requireCanonical:true});
    const {result:recipientCode}=await this.#request(operation,'eth_getCode',[address(transaction.to),atBlock]);
    if(recipientCode!=='0x')deny();
    let operatorEvidence;
    if(this.#operatorFees){
     // The independent source must use the chain's fee rules at this exact
     // canonical block. A missing or unknown operator fee cannot default to zero.
     const feeQuery=Object.freeze({chainId:query.chainId,blockHash:included.blockHash,blockNumber:Number(included.height),gasUsed:'21000'});
     const {value}=await operation.wait(()=>this.#operatorFees.invoke(this.#operatorMethod,feeQuery));
     operatorEvidence=snapshotWireRecord(value,['chainId','blockHash','blockNumber','gasUsed','operatorFeeWei']);
    }
    const block=await this.#includedBlock(operation,included);
    this.#operatorFees?.current();
    return projectDirectEthReceipt(query,transaction,receipt,block,recipientCode,operatorEvidence);
   }
   const selector=call.slice(0,10).toLowerCase();
   if(!['0xa9059cbb','0x8e6cb5aa'].includes(selector))return null;
   const direct=selector==='0xa9059cbb';
   const tokenReceipt=select(receipt,includedReceiptFields);
   tokenReceipt.logs=snapshotWireTuple(receipt.logs,direct?1:2).map(log=>select(log,logFields));
   const block=await this.#includedBlock(operation,included);
   return direct?projectDirectTokenReceipt(query,transaction,tokenReceipt,block):projectDeviceWalletTokenReceipt(query,transaction,tokenReceipt,block);
  }catch{deny();}
  finally{operation.retire();}
 }

 async readSwapHistory(input){
  const operation=new I_MortalBoundedOperation();
  try{
   const fields=[...includedReceiptFields,'type',...uniswapV3ReceiptFeeFields(this.#chain)];
   const included=await this.#includedTransaction(operation,input,[...txFields,...uniswapV3TransactionFeeFields(this.#chain)],fields);
   const {transaction,receipt}=included;
   receipt.logs=snapshotWireTuple(receipt.logs,this.#chain==='4217'?4:3).map(log=>select(log,logFields));
   const block=await this.#includedBlock(operation,included);
   return {transaction,receipt,block};
  }catch{deny();}
  finally{operation.retire();}
 }

 async readCanonicalBlock(input){
  const operation=new I_MortalBoundedOperation();
  try{
   const {chainId,blockNumber}=snapshotWireRecord(input,['chainId','blockNumber']);
   if(chainId!==this.#chain||!Number.isSafeInteger(blockNumber)||blockNumber<0)deny();
   await this.#requireChain(operation);
   const head=await this.#block(operation,'finalized'),finalizedThrough=wireQuantity(head.number);
   hash(head.hash);
   if(finalizedThrough>safe||finalizedThrough<BigInt(blockNumber))deny();
   const block=await this.#block(operation,'0x'+blockNumber.toString(16));
   const blockHash=hash(block.hash);
   if(wireQuantity(block.number)!==BigInt(blockNumber)||
      finalizedThrough===BigInt(blockNumber)&&hash(head.hash)!==blockHash)deny();
   await this.#requireChain(operation);
   operation.assertCurrent();
   return {chainId,blockNumber,blockHash,finalizedThrough:Number(finalizedThrough)};
  }catch{deny();}
  finally{operation.retire();}
 }

 async readBlockTransactionRoster(input){
  const operation=new I_MortalBoundedOperation();
  try{
   const {chainId,blockNumber,blockHash}=snapshotWireRecord(input,['chainId','blockNumber','blockHash']);
   if(chainId!==this.#chain||!Number.isSafeInteger(blockNumber)||blockNumber<=0||hash(blockHash)!==blockHash)deny();
   await this.#requireChain(operation);
   const head=await this.#block(operation,'finalized'),finalizedThrough=wireQuantity(head.number);
   const headHash=hash(head.hash);
   if(finalizedThrough>safe||finalizedThrough<BigInt(blockNumber)||finalizedThrough===BigInt(blockNumber)&&headHash!==blockHash)deny();
   const {result}=await this.#request(operation,'eth_getBlockByNumber',['0x'+blockNumber.toString(16),false]);
   const block=select(result,['hash','number','parentHash','transactions']);
   const parentHash=hash(block.parentHash);
   if(wireQuantity(block.number)!==BigInt(blockNumber)||hash(block.hash)!==blockHash||
      parentHash===blockHash||/^0x0{64}$/.test(parentHash))deny();
   const transactions=snapshotHistoryTransactionRoster(block.transactions);
   await this.#requireChain(operation);
   operation.assertCurrent();
   return {chainId,blockNumber,blockHash,parentHash,transactions};
  }catch{deny();}
  finally{operation.retire();}
 }
}
