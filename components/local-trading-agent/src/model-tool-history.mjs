// I_Mortal structural history binding only, not result provenance or authorization.
// Internal callers supply JSON-decoded, role/schema-validated messages.
import {validateModelCalls} from './llm-auth-boundary.mjs';
export function validateModelToolHistory(messages){
 const used=new Set(),pending=new Set();
 for(const message of messages){
  if(message.role==='tool'){
   if(!pending.delete(message.tool_call_id))throw Error('CHAT_PLAN_INVALID');
   continue;
  }
  if(pending.size)throw Error('CHAT_PLAN_INVALID');
  if(message.tool_calls!==undefined){
   for(const call of validateModelCalls(message.tool_calls)){
    if(used.has(call.id))throw Error('CHAT_PLAN_INVALID');
    used.add(call.id);pending.add(call.id);
   }
  }
 }
 if(pending.size)throw Error('CHAT_PLAN_INVALID');
}
