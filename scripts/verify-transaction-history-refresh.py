"""Offline history display/native read acceptance; never deploys or trades."""
from pathlib import Path
import hashlib,json,subprocess,tempfile,shutil,re
root=Path(__file__).resolve().parents[1];review=root/'artifacts/uniswap-review-2026-10-26'
agent=review/'transaction-history-refresh-agent-v1';web=review/'transaction-history-refresh-web-v3';custody=review/'dex-session-adapters-v3'
ai=json.loads((agent/'obfuscation-inventory.json').read_text());wi=json.loads((web/'hardening-inventory.json').read_text())
old_agent=json.loads((review/'transaction-history-agent-v3/obfuscation-inventory.json').read_text());old_web=json.loads((review/'transaction-history-web-v5/hardening-inventory.json').read_text())
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert {n for n,v in ai['files'].items() if v!=old_agent['files'].get(n)}=={'src/service.mjs'}
assert {n for n,v in wi['files'].items() if v!=old_web['files'].get(n)}=={'transaction-history-model.mjs','transaction-view.mjs','wallet-transactions.js'}
source_files=['components/local-trading-agent/src/service.mjs',*[f'components/account-authentication-host/wwwroot/{n}' for n in ['wallet-transactions.js','transaction-view.mjs','transaction-history-model.mjs']]]
source_pins={n:sha(root/n) for n in source_files}
def pins():
 for n,v in ai['sources'].items():assert sha(root/'components/local-trading-agent'/n)==v,n
 for n,v in ai['files'].items():assert sha(agent/n)==v,n
 for n,v in wi['files'].items():assert sha(web/'wwwroot'/n)==v,n
 for n,v in source_pins.items():assert sha(root/n)==v,n
pins()
holder=Path(tempfile.mkdtemp(prefix='imortal-history-refresh-',dir='/var/tmp'));components=holder/'components';components.mkdir()
for p in (root/'components').iterdir():
 if p.name not in {'local-trading-agent','account-authentication-host','wallet-ui-tests','wallet-contracts'}:(components/p.name).symlink_to(p,target_is_directory=p.is_dir())
target=components/'local-trading-agent';shutil.copytree(agent,target);shutil.copytree(root/'components/local-trading-agent/tests',target/'tests');(target/'node_modules').symlink_to(root/'components/local-trading-agent/node_modules',target_is_directory=True)
host=components/'account-authentication-host';host.mkdir();shutil.copytree(web/'wwwroot',host/'wwwroot')
ui=components/'wallet-ui-tests';shutil.copytree(root/'components/wallet-ui-tests',ui,ignore=shutil.ignore_patterns('node_modules','artifacts'));(ui/'node_modules').symlink_to(root/'components/wallet-ui-tests/node_modules',target_is_directory=True)
wallet=components/'wallet-contracts';(wallet/'custody').mkdir(parents=True);(wallet/'node_modules').symlink_to(root/'components/wallet-contracts/node_modules',target_is_directory=True)
for n in ['dex-session.mjs','dex-session-deployment.mjs']:shutil.copyfile(custody/n,wallet/'custody'/n)
names=['transaction-history-service.test.mjs','service.test.mjs','native-worker.test.mjs','chat-transactions.test.mjs','transaction-history.test.mjs','runtime-transaction-history.test.mjs','public-error-boundaries.test.mjs','runtime-authorization.test.mjs']
results={}
for label,base in [('source',root/'components/local-trading-agent'),('transformed',target)]:
 p=subprocess.run(['node','--test','--test-concurrency=4',*[str(base/'tests'/n) for n in names]],capture_output=True,text=True,timeout=240)
 (review/f'transaction-history-refresh-{label}.log').write_text(p.stdout+p.stderr)
 counts={k:int(v) for k,v in re.findall(r'^# (tests|pass|fail|skipped|cancelled) (\d+)$',p.stdout,re.M)}
 results[label]={'exit':p.returncode,**counts};assert p.returncode==0 and counts.get('pass')==108 and counts.get('skipped')==0,results[label]
 print(json.dumps({label:results[label]}),flush=True)
models={}
for label,base in [('source',root/'components/wallet-ui-tests'),('transformed',ui)]:
 p=subprocess.run(['node','--test',str(base/'transaction-history-model.mjs')],capture_output=True,text=True,timeout=60)
 assert p.returncode==0 and re.search(r'^# tests 10$',p.stdout,re.M),p.stdout+p.stderr
 models[label]={'passed':10,'output':p.stdout+p.stderr}
uis=[]
for n in ['transactions','transaction-details','transaction-history-native','transaction-history-refresh','wallet-execution','wallet-execution-ui','wallet-execution-context','native-context-loss']:
 p=subprocess.run(['node',str(ui/(n+'.mjs'))],capture_output=True,text=True,timeout=120)
 uis.append({'suite':n,'exit':p.returncode,'output':p.stdout+p.stderr});assert p.returncode==0,uis[-1]
pins()
report={'scope':'offline-agent-and-user-transaction-display-refresh','agent_tests':results,'merge_model_tests':models,'transformed_ui':uis,'source_sha256':source_pins,'artifact_sha256':{'agent_inventory':sha(agent/'obfuscation-inventory.json'),'web_inventory':sha(web/'hardening-inventory.json')},'pins_verified_before_and_after':True,'agent_transformed_modules':len(ai['transformed']),'web_transformed_modules':wi['transformedFiles'],'native_platform_code_changed':False,'physical_device_acceptance':False,'production_ready':False,'incoming_fee_source_installed':False,'live_signing_enabled':False,'account_ui_url':'https://localhost:7443/wallet.html#activity','preview_ui_url':'https://localhost:7443/wallet.html?preview=1#activity','test_root':str(holder)}
with (review/'transaction-history-refresh-review-v1.json').open('x') as stream:stream.write(json.dumps(report,indent=2)+'\n')
print(json.dumps({'agent_tests':results,'merge_model_tests':10,'transformed_ui_suites':len(uis),'production_ready':False}))
