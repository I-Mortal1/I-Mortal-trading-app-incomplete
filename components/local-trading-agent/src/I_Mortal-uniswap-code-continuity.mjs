// Pending protected-host selection. The replay authority supplies full
// execution coverage, including reverted writes, child calls and protocol
// transitions outside the transaction list. Matching end states alone does
// not establish continuity.
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {snapshotHistoryTransactionRoster,snapshotWireRecord,snapshotWireTuple} from './I_Mortal-evm-history-wire.mjs';
import {digest} from './I_Mortal-public-canonical.mjs';
import {pinGateway} from './pinned-gateway.mjs';

const error='PROTECTED_UNISWAP_CODE_CONTINUITY_REQUIRED';
const deny=()=>{throw Error(error);};
const zeroWord='0x'+'0'.repeat(64);
const exact=(value,pattern)=>typeof value==='string'&&pattern.exec(value)?.[0]===value;
const hash=value=>exact(value,/^0x[0-9a-f]{64}$/)&&value!==zeroWord;
const address=value=>exact(value,/^0x[0-9a-f]{40}$/)&&!/^0x0{40}$/.test(value);
const blockNames=['chainId','blockNumber','blockHash'];
const profileNames=[...blockNames,'address','kind','runtimeHash','implementation','implementationHash'];
const expectedStateNames=['runtimeHash','implementationHash','implementationSlot','beaconSlot'];
const noTouches=['runtimeTouched','implementationCodeTouched','routeTouched'];
const matches=(value,scope)=>Object.keys(scope).every(key=>value[key]===scope[key]);

export class UniswapCodeContinuityVerifier{
 #roster;#replay;

 constructor(roster,replay){
  if(roster===replay)deny();
  this.#roster=pinGateway(roster,['readBlockTransactionRoster'],error);
  this.#replay=pinGateway(replay,['readCodeTransitions'],error);
 }

 async requireCodeAtExecution(input){
  const operation=new I_MortalBoundedOperation();
  try{
   const profile=snapshotWireRecord(input,profileNames);
   const block=Object.freeze({chainId:profile.chainId,blockNumber:profile.blockNumber,blockHash:profile.blockHash});
   if(!exact(block.chainId,/^[1-9]\d{0,15}$/)||!Number.isSafeInteger(Number(block.chainId))||
      !Number.isSafeInteger(block.blockNumber)||block.blockNumber<=0||!hash(block.blockHash)||!address(profile.address)||
      !hash(profile.runtimeHash)||!['standalone','eip1967-direct'].includes(profile.kind))deny();
   const proxy=profile.kind==='eip1967-direct';
   if(proxy?(!address(profile.implementation)||profile.address===profile.implementation||!hash(profile.implementationHash)):
      (profile.implementation!==null||profile.implementationHash!==null))deny();
   const invoke=async(port,method,query)=>(await operation.wait(()=>port.invoke(method,query))).value;
   const readRoster=async()=>{
    const roster=snapshotWireRecord(await invoke(this.#roster,'readBlockTransactionRoster',block),[...blockNames,'parentHash','transactions']);
    if(!matches(roster,block)||!hash(roster.parentHash)||roster.parentHash===block.blockHash)deny();
    return {...roster,transactions:snapshotHistoryTransactionRoster(roster.transactions)};
   };
   const roster=await readRoster(),rosterDigest=digest(roster);
   const query=Object.freeze({...block,parentHash:roster.parentHash,address:profile.address,
    implementation:profile.implementation,rosterDigest});
   const evidence=snapshotWireRecord(await invoke(this.#replay,'readCodeTransitions',query),
    [...Object.keys(query),'complete','beforeTransactions','afterTransactions','opening','closing','transitions']);
   if(!matches(evidence,query)||evidence.complete!==true)deny();
   const expected={runtimeHash:profile.runtimeHash,implementationHash:profile.implementationHash,
    implementationSlot:proxy?'0x'+profile.implementation.slice(2).padStart(64,'0'):zeroWord,beaconSlot:zeroWord};
   for(const state of [evidence.opening,evidence.closing])
    if(!matches(snapshotWireRecord(state,expectedStateNames),expected))deny();
   for(const stage of [evidence.beforeTransactions,evidence.afterTransactions])
    if(Object.values(snapshotWireRecord(stage,noTouches)).some(value=>value!==false))deny();
   const transitions=snapshotWireTuple(evidence.transitions,roster.transactions.length);
   for(let index=0;index<transitions.length;index++){
    const step=snapshotWireRecord(transitions[index],['transactionHash','complete',...noTouches]);
    if(step.transactionHash!==roster.transactions[index]||step.complete!==true||noTouches.some(name=>step[name]!==false))deny();
   }
   if(digest(await readRoster())!==rosterDigest)deny();
   this.#roster.current();
   this.#replay.current();
   operation.assertCurrent();
   return true;
  }catch{deny();}
  finally{operation.retire();}
 }
}
