// I_Mortal trusted transport helper, not an agent/model tool or network client.
// A deadline bounds the whole read, not each chunk; cleanup cannot hold a reply.
export async function readBoundedResponseBytes(response,{maximum,timeoutMs=30000}={}){
 const deny=()=>Error('PROVIDER_RESPONSE_REJECTED');
 if(!Number.isSafeInteger(maximum)||maximum<1||maximum>4000000||
    !Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>30000)throw deny();
 let reader,timer;
 try{
  const raw=response.headers.get('content-length');
  if(raw!==null&&(raw.length>20||!/^\d+$/.test(raw)||Number(raw)>maximum))throw deny();
  reader=response.body?.getReader();if(!reader)throw deny();
  const deadline=new Promise((_,reject)=>{timer=setTimeout(()=>reject(deny()),timeoutMs);});
  const parts=[];let bytes=0,reads=0;
  for(;;){
   if(++reads>4096)throw deny();
   const item=await Promise.race([Promise.resolve().then(()=>reader.read()),deadline]);
   if(!item||typeof item.done!=='boolean')throw deny();
   if(item.done)break;
   const value=item.value;
   if(!(value instanceof Uint8Array))throw deny();
   bytes+=value.byteLength;if(bytes>maximum)throw deny();
   // Own the snapshot; a reused transport buffer cannot change prior chunks.
   parts.push(Buffer.from(value));
  }
  return Buffer.concat(parts,bytes);
 }catch{throw deny();}
 finally{
  clearTimeout(timer);
  // Observe failure without awaiting an unbounded cancellation promise.
  if(reader)void Promise.resolve().then(()=>reader.cancel()).catch(()=>{});
 }
}

export async function readBoundedResponseJson(response,options){
 try{
  const bytes=await readBoundedResponseBytes(response,options);
  return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
 }catch{throw Error('PROVIDER_RESPONSE_REJECTED');}
}
