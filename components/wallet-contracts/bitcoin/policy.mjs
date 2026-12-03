import * as btc from '@scure/btc-signer';
import {createHash} from 'node:crypto';
const hex=value=>Buffer.from(value).toString('hex');
const equal=(a,b)=>hex(a)===hex(b);
const sats=value=>{if(typeof value!=='string'||!/^(0|[1-9]\d{0,15})$/.test(value)||BigInt(value)>2100000000000000n)throw Error('INVALID_BITCOIN_AMOUNT');return BigInt(value);};
export function bitcoinWalletPolicy({devicePublicKey,agentPublicKey,network}){
 const net={mainnet:btc.NETWORK,testnet:btc.TEST_NETWORK}[network];if(!net)throw Error('UNSUPPORTED_BITCOIN_NETWORK');
 if(!(devicePublicKey instanceof Uint8Array)||!(agentPublicKey instanceof Uint8Array)||devicePublicKey.length!==33||agentPublicKey.length!==33||equal(devicePublicKey,agentPublicKey))throw Error('INDEPENDENT_BITCOIN_KEYS_REQUIRED');
 const sorted=[Uint8Array.from(devicePublicKey),Uint8Array.from(agentPublicKey)].sort((a,b)=>Buffer.compare(a,b));
 const payment=btc.p2wsh(btc.p2ms(2,sorted),net);
 return Object.freeze({network,address:payment.address,scriptHex:hex(payment.script),witnessScriptHex:hex(payment.witnessScript),devicePublicKeyHex:hex(devicePublicKey),agentPublicKeyHex:hex(agentPublicKey),requiresBothSigners:true});
}
/// Native review only. There is no key import, signing, finalization or broadcast.
/// verifiedPrevouts must come from the authenticated self-hosted Bitcoin view,
/// not a scanner/PSBT-supplied assertion that an input has the claimed value.
export function reviewBitcoinPsbt({psbt,policy,verifiedPrevouts,recipients,maximumFeeSats}){
 if(!(psbt instanceof Uint8Array)||psbt.length>262144||!policy?.requiresBothSigners||!Array.isArray(recipients)||recipients.length<1||recipients.length>10||!verifiedPrevouts||Object.getPrototypeOf(verifiedPrevouts)!==Object.prototype)throw Error('INVALID_BITCOIN_REVIEW');
 const expected=bitcoinWalletPolicy({devicePublicKey:Uint8Array.from(Buffer.from(policy.devicePublicKeyHex??'','hex')),agentPublicKey:Uint8Array.from(Buffer.from(policy.agentPublicKeyHex??'','hex')),network:policy.network});
 if(expected.scriptHex!==policy.scriptHex||expected.witnessScriptHex!==policy.witnessScriptHex||expected.address!==policy.address)throw Error('BITCOIN_POLICY_MISMATCH');
 const tx=btc.Transaction.fromPSBT(psbt,{strictPrevoutValidation:true,unknown:'strict',proprietary:'strict',allowUnknownInputs:false,allowUnknownOutputs:false});
 if(!equal(tx.toPSBT(0),psbt)||tx.version!==2||tx.lockTime!==0||tx.inputsLength<1||tx.inputsLength>50||tx.outputsLength<recipients.length||tx.outputsLength>recipients.length+1)throw Error('UNSUPPORTED_PSBT_SHAPE');
 let total=0n;const seen=new Set();
 for(let i=0;i<tx.inputsLength;i++){
  const input=tx.getInput(i),txid=hex(input.txid),outpoint=txid+':'+input.index;
  if(Object.keys(input).some(key=>!['txid','index','sequence','sighashType','nonWitnessUtxo','witnessUtxo','witnessScript'].includes(key)))throw Error('UNSUPPORTED_BITCOIN_INPUT_METADATA');
  if(seen.has(outpoint)||input.sighashType!==1||input.sequence!==0xfffffffd||input.finalScriptSig?.length||input.finalScriptWitness?.length||input.partialSig?.length||!input.witnessUtxo||!input.nonWitnessUtxo||hex(input.witnessUtxo.script)!==policy.scriptHex||hex(input.witnessScript??[])!==policy.witnessScriptHex)throw Error('UNSAFE_BITCOIN_INPUT');seen.add(outpoint);
  const raw=verifiedPrevouts[outpoint];if(!(raw instanceof Uint8Array))throw Error('VERIFIED_PREVOUT_REQUIRED');
  const previous=btc.Transaction.fromRaw(raw),output=previous.getOutput(input.index);
  if(previous.id!==txid||!output||output.amount!==input.witnessUtxo.amount||hex(output.script)!==policy.scriptHex)throw Error('PREVOUT_MISMATCH');
  total+=output.amount;
 }
 let sent=0n;
 for(let i=0;i<tx.outputsLength;i++){
  const output=tx.getOutput(i);if(Object.keys(output).some(key=>!['amount','script'].includes(key)))throw Error('UNSUPPORTED_BITCOIN_OUTPUT_METADATA');if(!['pkh','wpkh','sh','wsh','tr'].includes(btc.OutScript.decode(output.script).type))throw Error('UNSUPPORTED_BITCOIN_OUTPUT');if(typeof output.amount!=='bigint'||output.amount<546n)throw Error('DUST_OR_INVALID_OUTPUT');
  if(i<recipients.length){const recipient=recipients[i];if(typeof recipient.scriptHex!=='string'||!/^(?:[\da-f]{2}){2,100}$/.test(recipient.scriptHex)||hex(output.script)!==recipient.scriptHex||output.amount!==sats(recipient.amountSats))throw Error('RECIPIENT_OUTPUT_MISMATCH');}
  else if(hex(output.script)!==policy.scriptHex)throw Error('UNKNOWN_CHANGE_OUTPUT');
  sent+=output.amount;
 }
 const fee=total-sent,maxFee=sats(maximumFeeSats);if(maxFee<=0n||fee<0n||fee>maxFee)throw Error('BITCOIN_FEE_LIMIT_EXCEEDED');
 return Object.freeze({reviewDigest:createHash('sha256').update(psbt).digest('hex'),unsignedTransactionDigest:createHash('sha256').update(tx.unsignedTx).digest('hex'),network:policy.network,feeSats:fee.toString(),requiresBothSigners:true,canBroadcast:false});
}
