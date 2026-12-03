// Pending protected-host selection. The journal producer must capture writes
// at execution time, including reverted writes and protocol boundaries. The
// independently admitted seal verifier must authenticate full coverage.
// Account mutations here mean account creation or deletion, not balance changes.
import {types} from 'node:util';
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {snapshotWireRecord,snapshotWireTuple} from './I_Mortal-evm-history-wire.mjs';
import {digest} from './I_Mortal-public-canonical.mjs';
import {pinGateway} from './pinned-gateway.mjs';

const error='PROTECTED_UNISWAP_REPLAY_JOURNAL_REQUIRED';
const deny=()=>{throw Error(error);};
const scopeNames=['chainId','blockNumber','blockHash','parentHash','address','implementation','rosterDigest'];
const stateNames=['runtimeHash','implementationHash','implementationSlot','beaconSlot'];
const routeSlots=new Set([
 '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc',
 '0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50',
]);
const exact=(value,pattern)=>typeof value==='string'&&pattern.exec(value)?.[0]===value;
const word=value=>exact(value,/^0x[0-9a-f]{64}$/);
const address=value=>exact(value,/^0x[0-9a-f]{40}$/)&&!/^0x0{40}$/.test(value);
const zeroWord='0x'+'0'.repeat(64);
const matches=(value,scope)=>scopeNames.every(key=>value[key]===scope[key]);

function list(value,minimum,maximum){
 if(types.isProxy(value)||!Array.isArray(value)||value.length<minimum||value.length>maximum)deny();
 return snapshotWireTuple(value,value.length);
}

function snapshotState(value){
 const state=snapshotWireRecord(value,stateNames);
 if(!word(state.runtimeHash)||state.runtimeHash===zeroWord||!word(state.implementationSlot)||!word(state.beaconSlot)||
    state.implementationHash!==null&&(!word(state.implementationHash)||state.implementationHash===zeroWord))deny();
 return state;
}

function snapshotJournal(value,scope){
 const raw=snapshotWireRecord(value,[...scopeNames,'version','complete','opening','closing','beforeTransactions','transactions','afterTransactions']);
 if(!matches(raw,scope)||raw.version!=='evm-code-mutations-v1'||raw.complete!==true)deny();
 let remaining=8192;
 const snapshotStage=(value,transaction)=>{
  const stage=snapshotWireRecord(value,transaction?['transactionHash','complete','mutations']:['complete','mutations']);
  if(stage.complete!==true||transaction&&(!word(stage.transactionHash)||stage.transactionHash===zeroWord))deny();
  const mutations=list(stage.mutations,0,Math.min(2048,remaining)).map(value=>{
   const item=snapshotWireRecord(value,['address','kind','slot']);
   if(item.address!==scope.address&&item.address!==scope.implementation||!address(item.address)||
      !['account','code','storage'].includes(item.kind)||(item.kind==='storage'?!word(item.slot):item.slot!==null))deny();
   return item;
  });
  remaining-=mutations.length;
  return {...stage,mutations};
 };
 const beforeTransactions=snapshotStage(raw.beforeTransactions,false);
 const transactions=list(raw.transactions,1,1024).map(stage=>snapshotStage(stage,true));
 if(new Set(transactions.map(stage=>stage.transactionHash)).size!==transactions.length)deny();
 const afterTransactions=snapshotStage(raw.afterTransactions,false);
 return {...scope,version:raw.version,complete:true,opening:snapshotState(raw.opening),closing:snapshotState(raw.closing),
  beforeTransactions,transactions,afterTransactions};
}

function touches(stage,scope){
 return {
  runtimeTouched:stage.mutations.some(item=>item.kind!=='storage'&&item.address===scope.address),
  implementationCodeTouched:stage.mutations.some(item=>item.kind!=='storage'&&item.address===scope.implementation),
  routeTouched:stage.mutations.some(item=>item.kind==='storage'&&item.address===scope.address&&routeSlots.has(item.slot)),
 };
}

export class UniswapReplayJournalReader{
 #journal;#seals;

 constructor(journal,seals){
  if(journal===seals)deny();
  this.#journal=pinGateway(journal,['readExecutionJournal'],error);
  this.#seals=pinGateway(seals,['requireSealedReplay'],error);
 }

 async readCodeTransitions(input){
  const operation=new I_MortalBoundedOperation();
  try{
   const scope=Object.freeze(snapshotWireRecord(input,scopeNames));
   if(!exact(scope.chainId,/^[1-9]\d{0,15}$/)||!Number.isSafeInteger(Number(scope.chainId))||
      !Number.isSafeInteger(scope.blockNumber)||scope.blockNumber<=0||!word(scope.blockHash)||!word(scope.parentHash)||
      [scope.blockHash,scope.parentHash].includes(zeroWord)||scope.blockHash===scope.parentHash||!address(scope.address)||
      scope.implementation!==null&&(!address(scope.implementation)||scope.implementation===scope.address)||
      !exact(scope.rosterDigest,/^[0-9a-f]{64}$/))deny();
   const invoke=async(port,method,query)=>(await operation.wait(()=>port.invoke(method,query))).value;
   const journal=snapshotJournal(await invoke(this.#journal,'readExecutionJournal',scope),scope);
   const seal=Object.freeze({...scope,version:journal.version,journalDigest:digest(journal)});
   if(await invoke(this.#seals,'requireSealedReplay',seal)!==true)deny();
   this.#journal.current();
   this.#seals.current();
   operation.assertCurrent();
   return {...scope,complete:true,opening:journal.opening,closing:journal.closing,
    beforeTransactions:touches(journal.beforeTransactions,scope),afterTransactions:touches(journal.afterTransactions,scope),
    transitions:journal.transactions.map(stage=>({transactionHash:stage.transactionHash,complete:true,...touches(stage,scope)}))};
  }catch{deny();}
  finally{operation.retire();}
 }
}
