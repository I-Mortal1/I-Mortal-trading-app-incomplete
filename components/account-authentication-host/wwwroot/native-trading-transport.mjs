// Only platform-injected APIs; never HTTP, generic window.postMessage or secrets.
export function resolveNativeTradingTransport(scope=globalThis){
 const windows=scope.chrome?.webview;
 if(windows?.postMessage&&windows?.addEventListener)return windows;
 const android=scope.imortalTrading;
 if(android?.postMessage){
  const listeners=new Set();android.onmessage=event=>{let data;try{data=JSON.parse(event.data);}catch{return;}for(const listener of listeners)listener({data});};
  return {postMessage:message=>android.postMessage(JSON.stringify(message)),addEventListener:(name,listener)=>{if(name==='message')listeners.add(listener);}};
 }
 const apple=scope.webkit?.messageHandlers?.imortalTrading??scope.imortalLinuxTrading;
 if(apple?.postMessage){
  const listeners=new Set();
  return {addEventListener:(name,listener)=>{if(name==='message')listeners.add(listener);},postMessage:message=>{
   // WKScriptMessageHandlerWithReply and Linux's injected promise wrapper.
   // Capture correlation before calling the native facade or crossing an await.
   const channel=Object.getOwnPropertyDescriptor(message,'channel'),id=Object.getOwnPropertyDescriptor(message,'id');
   if(!channel||!id||!Object.hasOwn(channel,'value')||!Object.hasOwn(id,'value')||typeof channel.value!=='string'||typeof id.value!=='string')throw Error('INVALID_NATIVE_REQUEST');
   const expectedChannel=channel.value,expectedId=id.value;
   Promise.resolve(apple.postMessage(message)).then(data=>{
    if(!data||typeof data!=='object')throw Error();
    const replyChannel=Object.getOwnPropertyDescriptor(data,'channel'),replyId=Object.getOwnPropertyDescriptor(data,'id');
    if(!replyChannel||!replyId||!Object.hasOwn(replyChannel,'value')||!Object.hasOwn(replyId,'value')||replyChannel.value!==expectedChannel||replyId.value!==expectedId)throw Error();
    for(const listener of listeners)listener({data});
   }).catch(()=>{for(const listener of listeners)listener({data:{channel:expectedChannel,id:expectedId,ok:false,error:'NATIVE_HOST_INTEGRATION_REQUIRED'}});});
  }};
 }
 return null;
}
export function hasNativeTradingTransport(scope=globalThis){return Boolean(scope.chrome?.webview?.postMessage||scope.imortalTrading?.postMessage||scope.webkit?.messageHandlers?.imortalTrading?.postMessage||scope.imortalLinuxTrading?.postMessage);}
