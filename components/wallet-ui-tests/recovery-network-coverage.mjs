import assert from'node:assert/strict';import{JSDOM}from'jsdom';import{pathToFileURL}from'node:url';import{resolve}from'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url),{mountRecoveryNetworkCoverage}=await import(new URL('recovery-network-coverage.mjs',root)),{RECOVERY_NETWORKS}=await import(new URL('recovery-network-catalog.mjs',root));
const dom=new JSDOM('<section id="coverage"></section>'),d=dom.window.document,c=d.getElementById('coverage');mountRecoveryNetworkCoverage(c,d);mountRecoveryNetworkCoverage(c,d);
assert.equal(c.querySelectorAll('details').length,1);assert.equal(c.querySelectorAll('li').length,0);
const details=c.querySelector('details');details.open=true;details.dispatchEvent(new dom.window.Event('toggle'));
assert.equal(c.querySelectorAll('li').length,RECOVERY_NETWORKS.length);assert.equal(new Set(RECOVERY_NETWORKS.map(n=>n.network)).size,RECOVERY_NETWORKS.length);
for(const id of ['bitcoin','solana']){assert.equal(RECOVERY_NETWORKS.find(n=>n.network===id).implemented,false);assert.equal(RECOVERY_NETWORKS.find(n=>n.network===id).enabled,false);}
assert.ok(RECOVERY_NETWORKS.every(n=>n.enabled===false));assert.equal(c.querySelectorAll('button,a,input').length,0);assert.ok(c.textContent.includes('No network is activated'));
dom.window.close();console.log('Passed 11 network recovery coverage UI checks; all '+RECOVERY_NETWORKS.length+' entries are informational and inactive.');
