// I_Mortal page-local CSRF coordination; no persistence/logging/native authority.
export function createAccountCsrfCache(){
 let token=null,pending=null;
 return Object.freeze({
  async get(load){
   if(token!==null)return token;
   if(pending!==null)return pending;
   if(typeof load!=='function')throw Error('ACCOUNT_REQUEST_FAILED');
   const operation=Promise.resolve().then(load).then(value=>{
    if(typeof value!=='string'||value.length<1||value.length>8192||/[^\x21-\x7e]/.test(value))throw Error('ACCOUNT_REQUEST_FAILED');
    token=Object.freeze({value});return token;
   });
   pending=operation;
   try{return await operation;}
   finally{if(pending===operation)pending=null;}
  },
  invalidate(usedToken){if(token!==null&&token===usedToken)token=null;}
 });
}
