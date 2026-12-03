// I_Mortal bounded browser account HTTP; no persistence, logging or native ports.
const MAX_JSON_BYTES=65536;
export async function fetchAccountJson(path,options,timeoutMs=25000){
 if(typeof timeoutMs!=='number'||!Number.isFinite(timeoutMs)||timeoutMs<=0||timeoutMs>25000)throw Error('ACCOUNT_REQUEST_FAILED');
 const controller=new AbortController();let reader=null,body=null,timer,finished=false;
 const cancel=()=>{controller.abort();try{const pending=reader?reader.cancel():body?.cancel();void pending?.catch(()=>{});}catch{}};
 const expired=new Promise((_,reject)=>{timer=setTimeout(()=>{cancel();reject(Error('ACCOUNT_REQUEST_FAILED'));},timeoutMs);});
 const operation=(async()=>{
  const response=await fetch(path,{...options,mode:'same-origin',credentials:'same-origin',redirect:'error',cache:'no-store',referrerPolicy:'no-referrer',signal:controller.signal});
  body=response.body;
  if(finished||controller.signal.aborted||response.redirected||response.type==='opaque'||response.type==='opaqueredirect'){cancel();throw Error('ACCOUNT_REQUEST_FAILED');}
  const length=response.headers.get('content-length');
  if(length!==null&&(!/^(?:0|[1-9][0-9]{0,8})$/.test(length)||Number(length)>MAX_JSON_BYTES))throw Error('ACCOUNT_REQUEST_FAILED');
  let value=null;
  if(response.status!==204&&body){
   reader=body.getReader();const chunks=[];let size=0,count=0;
   for(;;){
    const part=await reader.read();
    if(finished||controller.signal.aborted)throw Error('ACCOUNT_REQUEST_FAILED');
    if(part.done)break;
    if(++count>4096)throw Error('ACCOUNT_REQUEST_FAILED');
    if(!(part.value instanceof Uint8Array)||size+part.value.byteLength>MAX_JSON_BYTES)throw Error('ACCOUNT_REQUEST_FAILED');
    size+=part.value.byteLength;chunks.push(part.value);
   }
   if(size){
    if(!/^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type')??'')){
     if(response.ok)throw Error('ACCOUNT_REQUEST_FAILED');
    }else{
     const bytes=new Uint8Array(size);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.byteLength;}
     try{value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));}catch{if(response.ok)throw Error('ACCOUNT_REQUEST_FAILED');}
    }
   }else if(response.ok)throw Error('ACCOUNT_REQUEST_FAILED');
  }else if(response.ok&&response.status!==204)throw Error('ACCOUNT_REQUEST_FAILED');
  return Object.freeze({ok:response.ok,status:response.status,json:async()=>value});
 })();
 try{return await Promise.race([operation,expired]);}
 catch{throw Error('ACCOUNT_REQUEST_FAILED');}
 finally{finished=true;clearTimeout(timer);cancel();}
}
