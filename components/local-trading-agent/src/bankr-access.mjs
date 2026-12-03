import {readBoundedResponseBytes} from './I_Mortal-bounded-response.mjs';
// Only allowlisted usage metadata crosses to the UI. Provider text can contain secrets.
export async function bankrAccessError(response,{now=Date.now()}={}){
 let data={};
 try{const parsed=JSON.parse((await readBoundedResponseBytes(response,{maximum:16384,timeoutMs:5000})).toString());if(parsed&&typeof parsed==='object'&&!Array.isArray(parsed))data=parsed;}catch{}
 const kind=data?.error?.type??data?.errorCode??data?.code;
 const daily=response.status===429&&(['daily_limit_exceeded','daily_message_limit_exceeded'].includes(kind)||data.error==='Daily limit exceeded');
 const reason=daily?'messages':response.status===429?'rate':response.status===402?(kind==='daily_budget_exceeded'?'budget':'credits'):response.status===403&&['subscription_required','membership_required','BANKR_CLUB_REQUIRED'].includes(kind)?'membership':null;
 const error=Error(reason==='credits'?'BANKR_CREDITS_REQUIRED':reason?'BANKR_ACCESS_LIMITED':response.status===401||response.status===403?'BANKR_CONFIGURATION_REQUIRED':'BANKR_UNAVAILABLE');
 if(reason){
  const access={reason,source:'bankr',surface:'llm-gateway'};
  const rawReset=data.resetAt??data.error?.resetAt;
  const reset=typeof rawReset==='number'?rawReset:typeof rawReset==='string'&&/^\d{1,16}$/.test(rawReset)?Number(rawReset):NaN;
  if(Number.isFinite(reset)&&reset>now&&reset<=now+7*86400000)access.resetAt=reset;
  if(reason==='rate'&&!access.resetAt){const retry=response.headers.get('retry-after');if(retry){const seconds=Number(retry),at=Number.isFinite(seconds)?now+seconds*1000:Date.parse(retry);if(Number.isFinite(at)&&at>now&&at<=now+7*86400000)access.resetAt=at;}}
  if(reason==='messages')for(const key of ['limit','used']){const value=data[key];if(Number.isInteger(value)&&value>=0&&value<=1000000)access[key]=value;}
  error.access=Object.freeze(access);
 }
 return error;
}
