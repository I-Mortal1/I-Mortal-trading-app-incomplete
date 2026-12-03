// Pending protected-host selection. End-of-block RPC state is insufficient
// on its own to prove what code executed earlier in the block. The execution
// state authority must prove the approved code and route held throughout the
// scoped block, including the transaction's execution.
import {keccak256} from 'ethers';
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {exactWireHex,snapshotWireRecord} from './I_Mortal-evm-history-wire.mjs';
import {digest} from './I_Mortal-public-canonical.mjs';
import {pinGateway} from './pinned-gateway.mjs';

const error='PROTECTED_UNISWAP_HISTORICAL_CODE_REQUIRED';
const deny=()=>{throw Error(error);};
const zeroWord='0x'+'0'.repeat(64);
const hash=value=>exactWireHex(value,/^0x[0-9a-f]{64}$/);
const isAddress=value=>typeof value==='string'&&/^0x[0-9a-f]{40}$/.exec(value)?.[0]===value&&!/^0x0{40}$/.test(value);
const scopeNames=['chainId','blockNumber','blockHash','address'];
const profileNames=[...scopeNames,'kind','runtimeHash','implementation','implementationHash'];
const matches=(value,scope)=>scopeNames.every(name=>value[name]===scope[name]);

export class UniswapHistoricalCodeReader{
 #approval;#rpc;#execution;

 constructor(approval,rpc,execution){
  if(new Set([approval,rpc,execution]).size!==3)deny();
  this.#approval=pinGateway(approval,['readCodeProfile'],error);
  this.#rpc=pinGateway(rpc,['readCodeAt','readProxySlotsAt'],error);
  this.#execution=pinGateway(execution,['requireCodeAtExecution'],error);
 }

 async readEffectiveCode(input){
  const operation=new I_MortalBoundedOperation();
  try{
   const scope=Object.freeze(snapshotWireRecord(input,scopeNames));
   if(!isAddress(scope.address)||typeof scope.chainId!=='string'||/^[1-9]\d{0,15}$/.exec(scope.chainId)?.[0]!==scope.chainId||
      !Number.isSafeInteger(Number(scope.chainId))||!Number.isSafeInteger(scope.blockNumber)||scope.blockNumber<0||
      hash(scope.blockHash)===zeroWord)deny();
   const invoke=async(port,method,query)=>(await operation.wait(()=>port.invoke(method,query))).value;
   const readProfile=async()=>snapshotWireRecord(await invoke(this.#approval,'readCodeProfile',scope),profileNames);
   const profile=await readProfile();
   if(!matches(profile,scope)||!['standalone','eip1967-direct'].includes(profile.kind)||hash(profile.runtimeHash)===zeroWord)deny();
   const proxy=profile.kind==='eip1967-direct';
   if(proxy?(!isAddress(profile.implementation)||profile.implementation===scope.address||hash(profile.implementationHash)===zeroWord):
      (profile.implementation!==null||profile.implementationHash!==null))deny();
   const codeHash=async address=>{
    const query=Object.freeze({...scope,address});
    const row=snapshotWireRecord(await invoke(this.#rpc,'readCodeAt',query),[...scopeNames,'code']);
    if(!matches(row,query)||typeof row.code!=='string'||row.code.length<4||row.code.length>262146||row.code.length%2!==0)deny();
    return keccak256(exactWireHex(row.code,/^0x[0-9a-f]+$/i));
   };
   const [runtimeHash,slots]=await Promise.all([codeHash(scope.address),
    invoke(this.#rpc,'readProxySlotsAt',scope).then(value=>snapshotWireRecord(value,[...scopeNames,'implementation','beacon'])),
   ]);
   const expectedSlot=proxy?'0x'+profile.implementation.slice(2).padStart(64,'0'):zeroWord;
   if(runtimeHash!==profile.runtimeHash||!matches(slots,scope)||slots.beacon!==zeroWord||slots.implementation!==expectedSlot)deny();
   const implementationHash=proxy?await codeHash(profile.implementation):null;
   if(implementationHash!==profile.implementationHash||
      await invoke(this.#execution,'requireCodeAtExecution',Object.freeze({...profile}))!==true||
      digest(profile)!==digest(await readProfile()))deny();
   this.#approval.current();
   this.#rpc.current();
   this.#execution.current();
   operation.assertCurrent();
   return {...scope,runtimeHash,implementationHash};
  }catch{deny();}
  finally{operation.retire();}
 }
}
