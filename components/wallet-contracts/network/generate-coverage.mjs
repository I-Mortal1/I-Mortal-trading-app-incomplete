import {readFileSync,writeFileSync} from 'node:fs';import {describeNetwork} from './capabilities.mjs';
const catalog=JSON.parse(readFileSync(new URL('../../account-authentication-host/wwwroot/data/network-catalog.json',import.meta.url),'utf8'));
const networks=catalog.networks.map(item=>({...describeNetwork(item.id),name:item.name}));
const report={date:'2026-10-16',source:'Existing I-Mortal market network catalog; listing is not custody support',total:networks.length,implementedFamilies:['evm','svm','bitcoin'],liveNetworks:0,networks};
writeFileSync(new URL('coverage.json',import.meta.url),JSON.stringify(report,null,2)+'\n');
console.log(JSON.stringify({catalogNetworks:networks.length,recognizedEvm:networks.filter(n=>n.family==='evm').length,recognizedOtherImplemented:networks.filter(n=>n.implementation&&n.family!=='evm').length,blockedWithoutImplementation:networks.filter(n=>!n.implementation).length,live:0}));
