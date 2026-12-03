// Operator-only synthetic provider adapter; never a production worker transport.
import {createBankrModelBroker} from '../src/bankr-model-broker.mjs';
import {createBankrConversation as conversation} from '../src/bankr-conversation.mjs';
import {createBankrInterpreter as interpreter} from '../src/bankr-chat.mjs';
function fixture(factory,{resolveCredential,fetchImpl,model,privacy='private',...rest}){
 return factory({...rest,model,privacy,completeModel:createBankrModelBroker({authorizeSession:async()=>true,resolveCredential,fetchImpl,model,privacy})});
}
export const createBankrConversation=options=>fixture(conversation,options);
export const createBankrInterpreter=options=>fixture(interpreter,options);
