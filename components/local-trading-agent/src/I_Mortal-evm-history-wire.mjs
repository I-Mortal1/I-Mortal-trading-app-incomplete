// Plain data decoding for protected history readers. Sources must be
// independently authenticated before their selected wire fields reach here.
import {types} from 'node:util';

const deny=()=>{throw Error('EVM_HISTORY_WIRE_REQUIRED');};
const safe=BigInt(Number.MAX_SAFE_INTEGER);

export function exactWireHex(value,pattern){
 if(typeof value!=='string'||pattern.exec(value)?.[0]!==value)deny();
 return value.toLowerCase();
}
const address=value=>exactWireHex(value,/^0x[0-9a-f]{40}$/i);
const hash=value=>exactWireHex(value,/^0x[0-9a-f]{64}$/i);
export const wireQuantity=value=>BigInt(exactWireHex(value,/^0x(?:0|[1-9a-f][0-9a-f]{0,63})$/));

// Check swap state through the pinned RPC method to bypass provider-level caches.
export async function requireCurrentSwapBlock(rpc,chainId,blockNumber,blockHash){
 try{
  if(!Number.isSafeInteger(blockNumber)||blockNumber<0)deny();
  const expectedHash=hash(blockHash);
  if(/^0x0{64}$/.test(expectedHash))deny();
  if(wireQuantity(await rpc.invoke('send','eth_chainId',[])).toString()!==chainId)deny();
  const height=BigInt(blockNumber);
  const head=wireQuantity(await rpc.invoke('send','eth_blockNumber',[]));
  if(head<height||head-height>2n||head>safe)deny();
  const block=await rpc.invoke('send','eth_getBlockByNumber',['0x'+height.toString(16),false]);
  if(!block||typeof block!=='object'||types.isProxy(block)||
     ![Object.prototype,null].includes(Object.getPrototypeOf(block)))deny();
  if(hash(Object.getOwnPropertyDescriptor(block,'hash')?.value)!==expectedHash||
     wireQuantity(Object.getOwnPropertyDescriptor(block,'number')?.value)!==height)deny();
  rpc.current();
  return expectedHash;
 }catch{throw Error('STALE_SWAP_SIMULATION');}
}

export async function readCanonicalSwapBalance(rpc,wallet,blockHash){
 try{
  const atBlock=Object.freeze({blockHash:hash(blockHash),requireCanonical:true});
  return wireQuantity(await rpc.invoke('send','eth_getBalance',[address(wallet),atBlock]));
 }catch{throw Error('INVALID_NATIVE_FEE_BALANCE');}
}

export const arbitrumNitroFirstBlock=22207818;
export const isArbitrumNitroHistoryChain=chainId=>chainId==='42161'||chainId==='421614';
export const isOpStackNativeHistoryChain=chainId=>['8453','84532','10','11155420'].includes(chainId);
export const isOpStackSwapHistoryChain=chainId=>['8453','10','130','196','480','1868','4326','42220','57073','7777777'].includes(chainId);

export function decodeOpStackOperatorFee(value,scope){
 try{
  const fee=snapshotWireRecord(value,['blockHash','blockNumber','chainId','gasUsed','operatorFeeWei']);
  if(!(isOpStackNativeHistoryChain(scope.chainId)||isOpStackSwapHistoryChain(scope.chainId))||
     fee.chainId!==scope.chainId||fee.blockNumber!==scope.blockNumber||
     hash(fee.blockHash)!==hash(scope.blockHash)||fee.gasUsed!==scope.gasUsed||typeof fee.operatorFeeWei!=='string'||
     /^(0|[1-9]\d{0,77})$/.exec(fee.operatorFeeWei)?.[0]!==fee.operatorFeeWei)return null;
  const total=BigInt(fee.operatorFeeWei);
  return total<(1n<<256n)?total:null;
 }catch{return null;}
}

export function snapshotWireRecord(value,names){
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const descriptors=Object.getOwnPropertyDescriptors(value);
 if(Reflect.ownKeys(descriptors).length!==names.length)deny();
 return Object.fromEntries(names.map(name=>{
  const d=Object.hasOwn(descriptors,name)&&descriptors[name];
  if(!d||!d.enumerable||!Object.hasOwn(d,'value'))deny();
  return [name,d.value];
 }));
}

export function snapshotWireTuple(value,length){
 if(types.isProxy(value)||!Array.isArray(value)||Object.getPrototypeOf(value)!==Array.prototype||value.length!==length)deny();
 const descriptors=Object.getOwnPropertyDescriptors(value);
 if(Reflect.ownKeys(descriptors).length!==length+1)deny();
 return Array.from({length},(_,index)=>{
  const d=descriptors[index];
  if(!d||!d.enumerable||!Object.hasOwn(d,'value'))deny();
  return d.value;
 });
}

export function snapshotHistoryTransactionRoster(value){
 if(types.isProxy(value)||!Array.isArray(value)||value.length<1||value.length>1024)deny();
 const transactions=snapshotWireTuple(value,value.length).map(hash);
 if(new Set(transactions).size!==transactions.length||transactions.some(hash=>/^0x0{64}$/.test(hash)))deny();
 return transactions;
}

export function decodeWireHistoryLog(value,inclusion,topicCount){
 const log=snapshotWireRecord(value,['address','blockHash','blockNumber','data','logIndex','removed','topics','transactionHash']);
 const logIndex=wireQuantity(log.logIndex);
 if(hash(log.blockHash)!==inclusion.blockHash||wireQuantity(log.blockNumber)!==BigInt(inclusion.blockNumber)||
    hash(log.transactionHash)!==inclusion.transactionHash||logIndex>safe||log.removed!==false)deny();
 return {...inclusion,address:address(log.address),logIndex:Number(logIndex),removed:false,
  topics:snapshotWireTuple(log.topics,topicCount).map(hash),data:log.data};
}

// Extra fields are fixed by the projector. They are copied as inert values
// and must be validated there before any exposure to the history service.
export function decodeWireHistoryInclusion(wanted,transaction,receipt,block,txFields,receiptFields,{nativeValue=false}={}){
 const tx=snapshotWireRecord(transaction,['blockHash','blockNumber','chainId','from','hash','to','value',...txFields]);
 const result=snapshotWireRecord(receipt,['blockHash','blockNumber','from','logs','status','to','transactionHash',...receiptFields]);
 const header=snapshotWireRecord(block,['hash','number','timestamp']);
 const chainId=wireQuantity(tx.chainId).toString(),transactionHash=hash(wanted.transactionHash),blockHash=hash(tx.blockHash);
 const height=wireQuantity(tx.blockNumber),timeMs=wireQuantity(header.timestamp)*1000n;
 const from=address(tx.from),to=address(tx.to);
 const value=wireQuantity(tx.value);
 if(chainId!==wanted.chainId||height>safe||timeMs>8640000000000000n||
    hash(tx.hash)!==transactionHash||hash(result.transactionHash)!==transactionHash||
    hash(result.blockHash)!==blockHash||hash(header.hash)!==blockHash||
    wireQuantity(result.blockNumber)!==height||wireQuantity(header.number)!==height||
    address(result.from)!==from||address(result.to)!==to||wireQuantity(result.status)!==1n||(nativeValue?value===0n:value!==0n))deny();
 const inclusion={blockHash,blockNumber:Number(height),transactionHash};
 return {tx,result,inclusion,settled:{...inclusion,chainId,blockTimeMs:Number(timeMs),from,to,status:1,valueWei:value.toString()}};
}
