// Informational source coverage. Never accepts a wallet address or grants recovery.
import {RECOVERY_NETWORKS} from './recovery-network-catalog.mjs';
export function mountRecoveryNetworkCoverage(container,doc=document){
 if(!container||container.querySelector('.recovery-network-coverage'))return;
 const details=doc.createElement('details');details.className='recovery-network-coverage';
 const summary=doc.createElement('summary');summary.textContent='Network & token recovery coverage';
 const note=doc.createElement('p');note.textContent='Tokens follow the recovery policy of the wallet holding them. One recovery interface does not make every chain recoverable. Ethereum/EVM requires an enrolled V3 recovery wallet. The current Solana and Bitcoin wallet profiles require a recovery implementation and enrollment/migration before lost-device recovery can work. No network is activated by this list.';
 const list=doc.createElement('ul');list.setAttribute('aria-label','Network recovery implementation coverage');
 let populated=false;details.addEventListener('toggle',()=>{if(!details.open||populated)return;populated=true;for(const row of RECOVERY_NETWORKS){const item=doc.createElement('li'),name=doc.createElement('strong'),text=doc.createElement('span');name.textContent=row.name+' — ';text.textContent=row.implemented?'V3 recovery implementation · verified deployment and guardian enrollment required':row.requirement;item.append(name,text);list.append(item);}});
 details.append(summary,note,list);container.append(details);
}
