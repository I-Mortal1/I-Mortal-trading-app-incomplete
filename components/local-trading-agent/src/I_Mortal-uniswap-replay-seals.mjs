// Verify public signatures only. Key enrollment, trusted time, revocation and
// generation of authorized seals remain protected-host responsibilities.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {snapshotWireRecord,snapshotWireTuple} from './I_Mortal-evm-history-wire.mjs';
import {canonical} from './I_Mortal-public-canonical.mjs';
import {pinGateway} from './pinned-gateway.mjs';

const error='PROTECTED_UNISWAP_REPLAY_SEALS_REQUIRED';
const deny=()=>{throw Error(error);};
const exact=(value,pattern)=>typeof value==='string'&&pattern.exec(value)?.[0]===value;
const word=value=>exact(value,/^0x[0-9a-f]{64}$/)&&!/^0x0{64}$/.test(value);
const address=value=>exact(value,/^0x[0-9a-f]{40}$/)&&!/^0x0{40}$/.test(value);
const digest=value=>exact(value,/^[0-9a-f]{64}$/);
const scopeFields=['chainId','blockNumber','blockHash','parentHash','address','implementation','rosterDigest','version','journalDigest'];
const domain='imortal.uniswap.v3.replay-seal.v1';

function enrolledKey(encoded){
 if(!digest(encoded)||/^0{64}$/.test(encoded))deny();
 const der=Buffer.from('302a300506032b6570032100'+encoded,'hex');
 const key=createPublicKey({key:der,format:'der',type:'spki'});
 if(key.type!=='public'||key.asymmetricKeyType!=='ed25519'||!key.export({format:'der',type:'spki'}).equals(der))deny();
 return {key,fingerprint:createHash('sha256').update(der).digest('hex')};
}

export class UniswapReplaySealVerifier{
 #keys;#seals;#authority;

 constructor(encodedKeys,seals,authority){
  if(seals===authority)deny();
  this.#keys=snapshotWireTuple(encodedKeys,2).map(enrolledKey);
  if(this.#keys[0].fingerprint===this.#keys[1].fingerprint)deny();
  this.#seals=pinGateway(seals,['readReplaySeals'],error);
  this.#authority=pinGateway(authority,['readTrustedTime','requireCurrentReplayKeys'],error);
 }

 async requireSealedReplay(input){
  const operation=new I_MortalBoundedOperation();
  try{
   const scope=Object.freeze(snapshotWireRecord(input,scopeFields));
   if(!exact(scope.chainId,/^[1-9]\d{0,15}$/)||!Number.isSafeInteger(Number(scope.chainId))||
      !Number.isSafeInteger(scope.blockNumber)||scope.blockNumber<=0||!word(scope.blockHash)||!word(scope.parentHash)||
      scope.parentHash===scope.blockHash||!address(scope.address)||scope.implementation!==null&&
      (!address(scope.implementation)||scope.implementation===scope.address)||
      !digest(scope.journalDigest)||!digest(scope.rosterDigest)||scope.version!=='evm-code-mutations-v1')deny();
   const invoke=async(port,method,...args)=>(await operation.wait(()=>port.invoke(method,...args))).value;
   const seal=snapshotWireRecord(await invoke(this.#seals,'readReplaySeals',scope),['issuedAt','expiresAt','signatures']);
   const {issuedAt,expiresAt}=seal;
   if(!Number.isSafeInteger(issuedAt)||issuedAt<0||!Number.isSafeInteger(expiresAt)||
      expiresAt<=issuedAt||expiresAt-issuedAt>60000)deny();
   const keyFingerprints=Object.freeze(this.#keys.map(item=>item.fingerprint));
   const statement=Object.freeze({domain,scope,keyFingerprints,issuedAt,expiresAt});
   const signatures=snapshotWireTuple(seal.signatures,2).map(value=>{
    if(!exact(value,/^[0-9a-f]{128}$/))deny();
    return Buffer.from(value,'hex');
   });
   const inWindow=async()=>{
    const time=await invoke(this.#authority,'readTrustedTime');
    if(!Number.isSafeInteger(time)||time<issuedAt||time>=expiresAt)deny();
    return time;
   };
   const start=await inWindow();
   const message=Buffer.from(canonical(statement),'utf8');
   if(!this.#keys.every((item,index)=>verify(null,message,item.key,signatures[index])))deny();
   if(await invoke(this.#authority,'requireCurrentReplayKeys',statement)!==true||await inWindow()<start)deny();
   this.#seals.current();
   this.#authority.current();
   operation.assertCurrent();
   return true;
  }catch{deny();}
  finally{operation.retire();}
 }
}
