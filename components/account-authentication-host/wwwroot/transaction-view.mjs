const names={swap:'Swap',sell:'Sell',send:'Send',receive:'Receive',buy:'Buy','qr-payment':'QR payment','bankr-club':'Bankr Club subscription','bankr-credits':'LLM credit purchase'};
const feeNames={network:'Network gas',platform:'I-Mortal platform fee',exchange:'DEX / exchange fee',builder:'Hyperliquid builder fee',bridge:'Bridge fee'};
const hash=v=>typeof v==='string'&&(/^0x[\da-fA-F]{64}$/.test(v)||/^[1-9A-HJ-NP-Za-km-z]{64,88}$/.test(v));
function node(tag,text,className){const e=document.createElement(tag);e.textContent=text;if(className)e.className=className;return e;}
export function transactionSummary(item,open,{hideBalances=false}={}){
 const button=node('button','','transaction-receipt-trigger');
 button.type='button';
 button.setAttribute('aria-haspopup','dialog');
 button.append(node('strong',names[item.type]??'Transaction'),
  node('span',hideBalances?'••••••':item.amount+' '+item.asset),
  node('small',[item.venue==='uniswap'?'Uniswap':item.venue,item.network,'Confirmed',new Date(item.createdAt).toLocaleString()].filter(Boolean).join(' · ')));
 button.addEventListener('click',open);
 return button;
}
function copyable(label,value){const box=node('div','', 'transaction-reference'),caption=node('span',label),code=node('code',value),button=node('button','Copy');button.type='button';button.setAttribute('aria-label','Copy '+label.toLowerCase());button.addEventListener('click',async()=>{try{if(!navigator.clipboard?.writeText)throw Error();await navigator.clipboard.writeText(value);button.textContent='Copied';}catch{button.textContent='Select to copy';code.tabIndex=0;code.focus();const selection=window.getSelection(),range=document.createRange();range.selectNodeContents(code);selection?.removeAllRanges();selection?.addRange(range);}});box.append(caption,code,button);return box;}
export function transactionReceipt({transaction,explorer},preferences){
 const chain=transaction.chainSettlement,sameReference=chain.transactionHash===transaction.reference;
 const card=transactionCard(transaction,{...preferences,referenceLabel:sameReference?'Transaction hash':'Provider reference'});
 if(!sameReference)card.append(copyable('Blockchain transaction hash',chain.transactionHash));
 if(transaction.tokenContract)card.append(copyable(transaction.counterTokenContract?'Input token contract':'Token contract',transaction.tokenContract));
 if(transaction.counterTokenContract)card.append(copyable('Output token contract',transaction.counterTokenContract));
 const chainDetails=['Chain ID '+chain.chainId];
 if(chain.blockNumber!==undefined)chainDetails.push('Block '+chain.blockNumber);
 if(chain.confirmedAt!==undefined)chainDetails.push('Confirmed '+new Date(chain.confirmedAt).toLocaleString());
 card.append(node('p',chainDetails.join(' · ')));
 if(chain.blockHash)card.append(copyable('Block hash',chain.blockHash));
 if(explorer){
  const link=node('a','View on '+explorer.name,'transaction-explorer-link');
  link.href=explorer.url;link.target='_blank';link.rel='noopener noreferrer';
  card.append(link);
 }else card.append(node('p','Explorer link unavailable for this network.'));
 return card;
}
export function transactionCard(item,{hideBalances=false,referenceLabel}={}){
 const d=item.details??item,row=node('article','','transaction-history-row'),title=node('strong',({agent:'Agent · ',manual:'User · ',external:'Incoming / external · '}[d.origin]??'')+(names[item.type]??'Transaction'));
 const label=value=>hideBalances?'••••••':value;
 const quantity=item.amountFormat==='base-units'?' (base units; token decimals unverified)':'';
 row.append(title,node('span',label((item.status==='confirmed'?'':'Requested: ')+(item.direction==='in'?'+':item.direction==='out'?'−':'')+item.amount+' '+item.asset+quantity+(item.counterAmount?' → '+item.counterAmount+' '+item.counterAsset:item.counterAsset?' → '+item.counterAsset+' (output awaiting receipt)':''))));
 row.append(node('p',[item.status==='signed'?'Signed — awaiting submission verification':item.status,d.origin??'Origin not supplied',d.venue,item.network,item.mode==='paper'?'Paper — no on-chain funds moved':null,new Date(item.createdAt).toLocaleString()].filter(Boolean).join(' · ')));
 if(d.from)row.append(copyable('From',d.from));if(d.to)row.append(copyable('To',d.to));
 if(item.reference)row.append(copyable(referenceLabel??(hash(item.reference)?'Transaction hash':'Provider reference'),item.reference));else row.append(node('p','Transaction hash not yet available.'));
 const fees=node('dl','','transaction-fees');
 for(const kind of ['network','platform','exchange','builder','bridge']){
  const found=(Array.isArray(d.fees)?d.fees:[]).filter(f=>f.kind===kind);
  if(!found.length){if(['network','platform'].includes(kind)){fees.append(node('dt',feeNames[kind]),node('dd','Not supplied — not assumed zero'));}continue;}
  for(const f of found){const status={estimated:'Estimate — not charged',reserved:'Reserved — not yet deducted',charged:'Deducted / confirmed',refunded:'Refunded',waived:'Exempt / not charged',unavailable:'Awaiting verified fee receipt'}[f.status]??'Unverified';fees.append(node('dt',feeNames[kind]),node('dd',(f.amount===null||f.amount===undefined?'Amount unavailable':label(f.amount+' '+f.asset))+' · '+status+' · '+f.network+(f.includedInPlatformFee?' · Included in platform fee; do not add again':'')));if(f.reference)fees.append(node('dt','Fee settlement'),node('dd','', 'transaction-fee-reference'));if(f.reference)fees.lastChild.append(copyable(hash(f.reference)?'Fee transaction hash':'Fee reference',f.reference));}
 }
 row.append(fees);
 if(item.historyNotice)row.append(node('p',item.historyNotice,'security-warning'));
 if((Array.isArray(d.fees)?d.fees:[]).some(f=>f.kind==='platform'&&f.status==='charged'&&f.amount!==null&&f.amount!=='0')&&(['manual','external'].includes(d.origin)||d.venue==='hyperliquid'||item.mode==='paper'||['failed','cancelled'].includes(item.status)))row.append(node('p','Unexpected platform charge: this activity is exempt under the fee policy. Keep the fee reference and request a review.','security-warning'));
 return row;
}
