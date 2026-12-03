"""Offline shared-agent and custody candidate acceptance; never signs or deploys."""
from pathlib import Path
import hashlib,json,re,shutil,subprocess,tempfile
root=Path(__file__).resolve().parents[1];review=root/'artifacts/uniswap-review-2026-10-26'
agent=review/'dex-session-agent-v1';custody=review/'dex-session-adapters-v3'
inventory=json.loads((agent/'obfuscation-inventory.json').read_text())
custody_review=json.loads((custody/'review.json').read_text())
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
def verify():
 for name,pin in inventory['sources'].items():assert sha(root/'components/local-trading-agent'/name)==pin,name
 for name,pin in inventory['files'].items():assert sha(agent/name)==pin,name
 for name in ['dex-session.mjs','dex-session-deployment.mjs']:
  assert sha(custody/name)==custody_review['candidateSha256'][name],name
  source='components/wallet-contracts/custody/'+name
  assert sha(root/source)==custody_review['sourceSha256'][source],source
verify()
holder=Path(tempfile.mkdtemp(prefix='imortal-session-agent-',dir='/var/tmp'));components=holder/'components';components.mkdir()
for p in (root/'components').iterdir():
 if p.name not in ['local-trading-agent','wallet-contracts']:(components/p.name).symlink_to(p,target_is_directory=p.is_dir())
target=components/'local-trading-agent';shutil.copytree(agent,target);shutil.copytree(root/'components/local-trading-agent/tests',target/'tests')
(target/'node_modules').symlink_to(root/'components/local-trading-agent/node_modules',target_is_directory=True)
wallet=components/'wallet-contracts';(wallet/'custody').mkdir(parents=True)
(wallet/'node_modules').symlink_to(root/'components/wallet-contracts/node_modules',target_is_directory=True)
for name in ['dex-session.mjs','dex-session-deployment.mjs']:shutil.copyfile(custody/name,wallet/'custody'/name)
for name in ['dex-session.test.mjs','dex-session-deployment.test.mjs']:shutil.copyfile(root/'components/wallet-contracts/custody'/name,wallet/'custody'/name)
names={'dex-session-execution.test.mjs':8,'dex-prepared-execution.test.mjs':12,'dex-preflight-runtime.test.mjs':2,'solana-quote-boundary.test.mjs':10,'dex.test.mjs':5,'evm-driver.test.mjs':4,'solana-sdk-compat.test.mjs':2,'swap-preflight.test.mjs':6,'wallet-gas-authorization.test.mjs':15,'runtime-authorization.test.mjs':9,'runtime.test.mjs':6,'platform-trade-fees.test.mjs':9,'grant-boundary.test.mjs':13,'adapters.test.mjs':6,'wallet-activation.test.mjs':16,'tee-trading-adapter.test.mjs':8,'tee-trading-grant-boundary.test.mjs':22,'trading-delegation.test.mjs':18,'protected-trading-defaults.test.mjs':9,'exchange-permissions.test.mjs':6}
results={}
for label,base,contracts in [('source',root/'components/local-trading-agent',root/'components/wallet-contracts'),('transformed',target,wallet)]:
 files=[str(base/'tests'/n) for n in names]+[str(contracts/'custody'/n) for n in ['dex-session.test.mjs','dex-session-deployment.test.mjs']]
 p=subprocess.run(['node','--test',*files],capture_output=True,text=True,timeout=180)
 (review/f'dex-session-agent-{label}-v1.log').write_text(p.stdout+p.stderr)
 counts={k:int(v) for k,v in re.findall(r'^# (tests|pass|fail|skipped|cancelled) (\d+)$',p.stdout,re.M)}
 results[label]={'exit':p.returncode,**counts};assert p.returncode==0 and counts.get('pass')==sum(names.values())+14 and counts.get('skipped')==0,results[label]
verify()
for name,pin in inventory['files'].items():assert sha(target/name)==pin,name
for name in ['dex-session.mjs','dex-session-deployment.mjs']:assert sha(wallet/'custody'/name)==custody_review['candidateSha256'][name]
report={'scope':'offline-shared-session-agent-composition','tests':results,'agent_transformed_modules':len(inventory['transformed']),'custody_transformed_modules':2,'pins_verified_before_and_after':True,'agent_inventory_sha256':sha(agent/'obfuscation-inventory.json'),'custody_review_sha256':sha(custody/'review.json'),'test_root':str(holder),'protected_native_simulator_installed':False,'protected_executor_installed':False,'hardware_acceptance':False,'production_ready':False,'live_signing_enabled':False}
out=review/'dex-session-agent-software-review-v1.json'
with out.open('x') as stream:stream.write(json.dumps(report,indent=2)+'\n')
print(json.dumps({'tests':results,'production_ready':False}))
