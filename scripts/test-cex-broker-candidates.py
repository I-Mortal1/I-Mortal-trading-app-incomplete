"""Verify current transformed candidate pins and run broker/policy software tests.

Linux software only; external dependencies/platform siblings are source references.
This does not establish a measured workload, signing authority or native parity.
"""
from pathlib import Path
import hashlib,json,shutil,subprocess,tempfile,re
root=Path(__file__).resolve().parents[1]
review=root/'artifacts/uniswap-review-2026-10-26'
agent=review/'cex-broker-v4-agent';web=review/'cex-broker-v4-web'
inventory=json.loads((agent/'obfuscation-inventory.json').read_text())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def pins():
 for name,pin in inventory['files'].items():
  assert sha(agent/name)==pin, name
 for name,pin in inventory['sources'].items():
  assert sha(root/'components/local-trading-agent'/name)==pin,name
pins()
holder=Path(tempfile.mkdtemp(prefix='imortal-cex-broker-tests-',dir='/var/tmp'))
components=holder/'components';components.mkdir()
for entry in (root/'components').iterdir():
 if entry.name not in ['local-trading-agent','account-authentication-host','wallet-ui-tests']:
  (components/entry.name).symlink_to(entry,target_is_directory=entry.is_dir())
agentroot=components/'local-trading-agent';shutil.copytree(agent,agentroot)
shutil.copytree(root/'components/local-trading-agent/tests',agentroot/'tests')
(agentroot/'node_modules').symlink_to(root/'components/local-trading-agent/node_modules',target_is_directory=True)
host=components/'account-authentication-host';host.mkdir();shutil.copytree(web/'wwwroot',host/'wwwroot')
shutil.copytree(root/'components/wallet-ui-tests',components/'wallet-ui-tests',ignore=shutil.ignore_patterns('node_modules','artifacts'))
(components/'wallet-ui-tests/node_modules').symlink_to(root/'components/wallet-ui-tests/node_modules',target_is_directory=True)
names=['venue-fee-routing.test.mjs','platform-trade-fees.test.mjs','agent-order-monitor.test.mjs','runtime-authorization.test.mjs','runtime.test.mjs','service.test.mjs','onboarding.test.mjs','trading-delegation.test.mjs']
result=subprocess.run(['node','--test',*[str(agentroot/'tests'/name) for name in names]],capture_output=True,text=True,timeout=180)
(review/'cex-broker-v4-transformed-agent-tests.log').write_text(result.stdout+result.stderr)
counts={k:int(v) for k,v in re.findall(r'^# (tests|pass|fail|skipped|cancelled) (\d+)$',result.stdout,re.M)}
ui=[]
for name in ['registration-fee-consent.mjs','trade-fee-disclosure.mjs','venue-connections.mjs']:
 p=subprocess.run(['node',str(components/'wallet-ui-tests'/name)],capture_output=True,text=True,timeout=120)
 ui.append({'suite':name,'exit':p.returncode,'output':p.stdout+p.stderr})
pins()
for name,pin in inventory['files'].items():assert sha(agentroot/name)==pin,name
passed=result.returncode==0 and counts.get('tests')==80 and counts.get('pass')==80 and counts.get('skipped')==0 and all(x['exit']==0 for x in ui)
report={'scope':'transformed-broker-candidate-software-only','agent_modules':len(inventory['transformed']),'agent':counts,'ui':ui,'current_agent_source_and_candidate_pins_verified':True,'test_root':str(holder),'dependencies_and_other_platform_siblings_transformed':False,'passed':passed,'production_ready':False,'live_enabled':False}
(review/'cex-broker-v4-transformed-review.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps({'passed':passed,'agent':counts,'ui_suites':len(ui),'production_ready':False}))
raise SystemExit(0 if passed else 1)
