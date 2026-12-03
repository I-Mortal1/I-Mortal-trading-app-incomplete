// Public source coverage only; never a network enrollment or activation manifest.
import {readFile,writeFile} from 'node:fs/promises';import{describeRecoveryNetwork}from'../../components/wallet-contracts/network/recovery.mjs';
const base=new URL('../../components/account-authentication-host/wwwroot/',import.meta.url),catalog=JSON.parse(await readFile(new URL('data/network-catalog.json',base),'utf8'));
const names=new Map(catalog.networks.map(n=>[n.id,n.name]));names.set('bitcoin','Bitcoin');names.set('solana','Solana');names.set('eth','Ethereum');
const rows=[...names].map(([network,name])=>({name,...describeRecoveryNetwork(network,'recoverable-device-wallet-v3')})).sort((a,b)=>a.name.localeCompare(b.name));
await writeFile(new URL('recovery-network-catalog.mjs',base),'// Generated public implementation coverage; not account inventory or authority.\nexport const RECOVERY_NETWORKS='+JSON.stringify(rows)+';\n');
console.log('Generated '+rows.length+' network coverage entries; enabled=false.');
