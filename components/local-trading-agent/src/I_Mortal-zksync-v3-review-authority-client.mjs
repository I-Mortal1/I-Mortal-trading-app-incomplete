// Pending protected-host selection. exchange must be an admitted, authenticated
// private channel. Correlation fields do not authenticate a transport.
import {randomUUID} from 'node:crypto';
import {Buffer} from 'node:buffer';
import {types} from 'node:util';
import {snapshotWireRecord,snapshotWireTuple} from './I_Mortal-evm-history-wire.mjs';
import {canonical,digest} from './I_Mortal-public-canonical.mjs';
import {pinGateway} from './pinned-gateway.mjs';

const protocol='imortal-zksync-v3-review-authority-v1';
const replyProtocol='imortal-zksync-v3-review-authority-reply-v1';
const error='ZKSYNC_V3_REVIEW_AUTHORITY_CHANNEL_REQUIRED';
const planSha256='1e781b2872957ba62263a490b0cd8525a90520cf39560bc69e6ae4632f591f2d';
const scopeFields=['operationId','peerIds','planSha256'];
const hash=value=>typeof value==='string'&&/^[0-9a-f]{64}$/.exec(value)?.[0]===value&&!/^0{64}$/.test(value);
const maxFrameBytes=1024;
const typedArrayPrototype=Object.getPrototypeOf(Uint8Array.prototype);
const byteLengthOf=Object.getOwnPropertyDescriptor(typedArrayPrototype,'byteLength').get;
const bufferOf=Object.getOwnPropertyDescriptor(typedArrayPrototype,'buffer').get;

function reviewScope(value,claimed,completing=false){
 const fields=claimed?[...scopeFields,'claimId']:scopeFields;
 const scope=snapshotWireRecord(value,completing?[...fields,'resultDigest']:fields);
 const peers=snapshotWireTuple(scope.peerIds,2);
 if(!hash(scope.operationId)||scope.planSha256!==planSha256||!peers.every(hash)||peers[0]===peers[1]||
    (claimed&&!hash(scope.claimId))||(completing&&!hash(scope.resultDigest)))throw Error(error);
 return Object.freeze({...scope,peerIds:Object.freeze(peers)});
}

// The host supplies complete frames over its authenticated private channel.
export class ZksyncV3ReviewAuthorityWireTransport{
 #port;

 constructor(port){this.#port=pinGateway(port,['exchangeFrame'],error);}

 async exchange(value){
  try{
   const request=snapshotWireRecord(value,['protocol','action','nonce','scope']);
   if(request.protocol!==protocol||!['consume','current','retire','complete'].includes(request.action)||
      typeof request.nonce!=='string'||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(request.nonce)||
      request.nonce.length!==36)throw Error(error);
   request.scope=reviewScope(request.scope,request.action!=='consume',request.action==='complete');
   const frame=Buffer.from(canonical(request),'ascii');
   if(frame.length>maxFrameBytes)throw Error(error);
   const reply=await this.#port.invoke('exchangeFrame',frame);
   if(!types.isUint8Array(reply)||types.isSharedArrayBuffer(bufferOf.call(reply)))throw Error(error);
   const length=byteLengthOf.call(reply);
   if(length===0||length>maxFrameBytes)throw Error(error);
   const wire=Buffer.from(new Uint8Array(reply)).toString('latin1');
   if(/[^\x00-\x7f]/.test(wire))throw Error(error);
   const parsed=JSON.parse(wire);
   if(canonical(parsed)!==wire)throw Error(error);
   return parsed;
  }catch{throw Error(error);}
 }
}

export class ZksyncV3ReviewAuthorityClient{
 #transport;

 constructor(transport){this.#transport=pinGateway(transport,['exchange'],error);}

 async #request(action,value){
  try{
   const scope=reviewScope(value,action!=='consume',action==='complete');
   const request=Object.freeze({protocol,action,nonce:randomUUID(),scope});
   const wire=await this.#transport.invoke('exchange',request);
   const reply=snapshotWireRecord(wire,['protocol','action','nonce','requestDigest','result']);
   if(reply.protocol!==replyProtocol||reply.action!==action||reply.nonce!==request.nonce||
      reply.requestDigest!==digest(request))throw Error(error);
   if(action!=='consume'){
    if(reply.result!==true)throw Error(error);
    return true;
   }
   const claim=reviewScope(reply.result,true);
   if(claim.operationId!==scope.operationId||claim.planSha256!==scope.planSha256||
      claim.peerIds.some((peer,index)=>peer!==scope.peerIds[index]))throw Error(error);
   return claim;
  }catch{throw Error(error);}
 }

 consumeReview(scope){return this.#request('consume',scope);}
 isReviewCurrent(claim){return this.#request('current',claim);}
 retireReview(claim){return this.#request('retire',claim);}
 completeReview(completion){return this.#request('complete',completion);}
}
