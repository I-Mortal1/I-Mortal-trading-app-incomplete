"""Source/transformed DEX software checks; no real signing or network transactions."""
from pathlib import Path
import hashlib,json,re,shutil,subprocess,tempfile
root=Path(__file__).resolve().parents[1];review=root/'artifacts/uniswap-review-2026-10-26'
agent=review/'dex-execution-agent-v2';web=review/'dex-execution-web-v2'
ai=json.loads((agent/'obfuscation-inventory.json').read_text());wi=json.loads((web/'hardening-inventory.json').read_text())
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
def verify():
 for name,pin in ai['files'].items():assert sha(agent/name)==pin,name
 for name,pin in ai['sources'].items():assert sha(root/'components/local-trading-agent'/name)==pin,name
 for name,pin in wi['files'].items():assert sha(web/'wwwroot'/name)==pin,name
verify()
holder=Path(tempfile.mkdtemp(prefix='imortal-dex-execution-tests-',dir='/var/tmp'));components=holder/'components';components.mkdir()
for p in (root/'components').iterdir():
 if p.name not in ['local-trading-agent','account-authentication-host','wallet-ui-tests']:(components/p.name).symlink_to(p,target_is_directory=p.is_dir())
target=components/'local-trading-agent';shutil.copytree(agent,target);shutil.copytree(root/'components/local-trading-agent/tests',target/'tests')
(target/'node_modules').symlink_to(root/'components/local-trading-agent/node_modules',target_is_directory=True)
host=components/'account-authentication-host';host.mkdir();shutil.copytree(web/'wwwroot',host/'wwwroot')
shutil.copytree(root/'components/wallet-ui-tests',components/'wallet-ui-tests',ignore=shutil.ignore_patterns('node_modules','artifacts'))
(components/'wallet-ui-tests/node_modules').symlink_to(root/'components/wallet-ui-tests/node_modules',target_is_directory=True)
names={'dex-prepared-execution.test.mjs':12,'dex-preflight-runtime.test.mjs':2,'solana-quote-boundary.test.mjs':10,'dex.test.mjs':5,'evm-driver.test.mjs':4,'solana-sdk-compat.test.mjs':2,'swap-preflight.test.mjs':6,'wallet-gas-authorization.test.mjs':15,'runtime-authorization.test.mjs':9,'runtime.test.mjs':6,'platform-trade-fees.test.mjs':9,'grant-boundary.test.mjs':13,'adapters.test.mjs':6,'wallet-activation.test.mjs':16,'tee-trading-adapter.test.mjs':8,'tee-trading-grant-boundary.test.mjs':22,'trading-delegation.test.mjs':18,'protected-trading-defaults.test.mjs':9,'exchange-permissions.test.mjs':6}
results={}
for label,base in [('source',root/'components/local-trading-agent'),('transformed',target)]:
 p=subprocess.run(['node','--test',*[str(base/'tests'/n) for n in names]],capture_output=True,text=True,timeout=180)
 (review/f'dex-execution-{label}-tests-v2.log').write_text(p.stdout+p.stderr)
 counts={k:int(v) for k,v in re.findall(r'^# (tests|pass|fail|skipped|cancelled) (\d+)$',p.stdout,re.M)}
 results[label]={'exit':p.returncode,**counts};assert p.returncode==0 and counts.get('pass')==sum(names.values()) and counts.get('skipped')==0,results[label]
ui=[]
for name in ['registration-fee-consent.mjs','trade-fee-disclosure.mjs','venue-connections.mjs']:
 p=subprocess.run(['node',str(components/'wallet-ui-tests'/name)],capture_output=True,text=True,timeout=120)
 ui.append({'suite':name,'exit':p.returncode,'output':p.stdout+p.stderr});assert p.returncode==0,ui[-1]
verify()
for name,pin in ai['files'].items():assert sha(target/name)==pin
for name,pin in wi['files'].items():assert sha(host/'wwwroot'/name)==pin
report={'scope':'DEX-execution-local-software-candidate','tests':results,'transformed_agent_modules':len(ai['transformed']),'transformed_web_files':wi['transformedFiles'],'transformed_ui':ui,'pins_verified_before_and_after':True,'native_prepared_executor_installed':False,'protected_jupiter_executor_installed':False,'real_signing_or_network_transactions':False,'production_ready':False,'live_enabled':False,'test_root':str(holder),'other_platform_siblings_and_dependencies_transformed':False}
(review/'dex-execution-software-review-v2.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({'tests':results,'ui_suites':len(ui),'production_ready':False}))

