export const previewMode = new URLSearchParams(location.search).get('preview') === '1';
let csrf=null,session=new AbortController();
function retireSession(){
  const previous=session;
  session=new AbortController();
  csrf=null;
  previous.abort();
}
for(const event of ['imortal-account-access-lost','imortal-session-ended','pagehide'])
  globalThis.window?.addEventListener(event,retireSession);

export async function walletRequest(path,body={}, {signal}={}) {
  const account=session.signal;
  const current=signal?AbortSignal.any([account,signal]):account;
  const deadline=()=>AbortSignal.any([current,AbortSignal.timeout(15000)]);
  current.throwIfAborted();
  if(!csrf){
    const csrfSignal=deadline();
    const response=await fetch('/auth/web/csrf',{credentials:'same-origin',cache:'no-store',redirect:'error',signal:csrfSignal});
    csrfSignal.throwIfAborted();
    if(!response.ok)throw new Error('Session verification unavailable.');
    const {token}=await response.json();
    csrfSignal.throwIfAborted();
    if(typeof token!=='string'||!token||token.length>4096)throw new Error('Session verification unavailable.');
    csrf=token;
  }
  const requestSignal=deadline(),payload=JSON.stringify(body);
  requestSignal.throwIfAborted();
  const response=await fetch(path,{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',signal:requestSignal,headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:payload});
  requestSignal.throwIfAborted();
  if(response.status===401){
    if(typeof window!=='undefined')window.dispatchEvent(new window.CustomEvent('imortal-account-access-lost',{detail:{code:'ACCOUNT_CONTEXT_CHANGED'}}));
    else retireSession();
    location.replace('/#login');throw new Error('Sign in to continue.');
  }
  if(!response.ok){
    const error=await response.json().catch(()=>({}));
    requestSignal.throwIfAborted();
    throw new Error(error.message??'This service is not connected yet.');
  }
  if(response.status===204)return null;
  const result=await response.json();
  requestSignal.throwIfAborted();
  return result;
}
export function withPreview(path){return path+(previewMode?'?preview=1':'');}
