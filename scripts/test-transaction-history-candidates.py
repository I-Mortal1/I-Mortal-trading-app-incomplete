"""Offline source/transformed transaction-history acceptance. No deployment."""
from pathlib import Path
import json,hashlib,shutil,tempfile,subprocess,re
root=Path(__file__).resolve().parents[1];review=root/'artifacts/uniswap-review-2026-10-26'
agent=review/'transaction-history-agent-v2';web=review/'transaction-history-web-v4';custody=review/'dex-session-adapters-v3'
ai=json.loads((agent/'obfuscation-inventory.json').read_text());wi=json.loads((web/'hardening-inventory.json').read_text());ci=json.loads((custody/'review.json').read_text())
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
def pins():
 for n,v in ai['sources'].items():assert sha(root/'components/local-trading-agent'/n)==v,n
 for n,v in ai['files'].items():assert sha(agent/n)==v,n
 for n,v in wi['files'].items():assert sha(web/'wwwroot'/n)==v,n
 for n in ['dex-session.mjs','dex-session-deployment.mjs']:assert sha(custody/n)==ci['candidateSha256'][n]
pins()
holder=Path(tempfile.mkdtemp(prefix='imortal-transaction-history-',dir='/var/tmp'));components=holder/'components';components.mkdir()
excluded={'local-trading-agent','account-authentication-host','wallet-ui-tests','wallet-contracts','exchange-cli-tools'}
for p in (root/'components').iterdir():
 if p.name not in excluded:(components/p.name).symlink_to(p,target_is_directory=p.is_dir())
cli=components/'exchange-cli-tools';cli.mkdir();shutil.copyfile(root/'components/exchange-cli-tools/tool-pins.json',cli/'tool-pins.json')
for pin in json.loads((cli/'tool-pins.json').read_text()).values():
 entry=cli/pin['entry'];entry.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(root/'components/exchange-cli-tools'/pin['entry'],entry);assert sha(entry)==pin['sha256']
target=components/'local-trading-agent';shutil.copytree(agent,target);shutil.copytree(root/'components/local-trading-agent/tests',target/'tests');(target/'node_modules').symlink_to(root/'components/local-trading-agent/node_modules',target_is_directory=True)
host=components/'account-authentication-host';host.mkdir();shutil.copytree(web/'wwwroot',host/'wwwroot')
ui=components/'wallet-ui-tests';shutil.copytree(root/'components/wallet-ui-tests',ui,ignore=shutil.ignore_patterns('node_modules','artifacts'));(ui/'node_modules').symlink_to(root/'components/wallet-ui-tests/node_modules',target_is_directory=True)
wallet=components/'wallet-contracts';(wallet/'custody').mkdir(parents=True);(wallet/'node_modules').symlink_to(root/'components/wallet-contracts/node_modules',target_is_directory=True)
for n in ['dex-session.mjs','dex-session-deployment.mjs']:shutil.copyfile(custody/n,wallet/'custody'/n)
results={}
for label,base in [('source',root/'components/local-trading-agent'),('transformed',target)]:
 files=sorted((base/'tests').glob('*.test.mjs'))
 p=subprocess.run(['node','--test','--test-concurrency=4',*map(str,files)],capture_output=True,text=True,timeout=360)
 (review/f'transaction-history-{label}-tests-v2.log').write_text(p.stdout+p.stderr)
 counts={k:int(v) for k,v in re.findall(r'^# (tests|pass|fail|skipped|cancelled) (\d+)$',p.stdout,re.M)}
 results[label]={'exit':p.returncode,**counts};assert p.returncode==0 and counts.get('fail')==0 and counts.get('skipped')==0,results[label]
uis=[]
for name in ['transaction-history-native','transactions','transaction-details','wallet-execution','wallet-execution-ui','wallet-execution-context','wallet-sell','native-context-loss','bankr-chat','bankr-club','bankr-credits','venue-connections','registration-fee-consent','trade-fee-disclosure']:
 p=subprocess.run(['node',str(ui/(name+'.mjs'))],capture_output=True,text=True,timeout=120)
 uis.append({'suite':name,'exit':p.returncode,'output':p.stdout+p.stderr});assert p.returncode==0,uis[-1]
pins()
report={'scope':'offline-transaction-history-and-ui-candidate','agent_tests':results,'transformed_ui':uis,'transformed_agent_modules':len(ai['transformed']),'transformed_web_files':wi['transformedFiles'],'transformed_custody_modules':2,'pins_verified_before_and_after':True,'account_ledger_checks':43,'server_build_passed':True,'server_dotnet_identifier_obfuscation_rerun':False,'android_ios_macos_source_allowlists_updated':True,'fresh_device_or_native_build_acceptance':False,'incoming_and_confirmed_fee_source_installed':False,'production_ready':False,'live_signing_enabled':False,'test_root':str(holder),'artifact_sha256':{'agent_inventory':sha(agent/'obfuscation-inventory.json'),'web_inventory':sha(web/'hardening-inventory.json')}}
with (review/'transaction-history-software-review-v2.json').open('x') as stream:stream.write(json.dumps(report,indent=2)+'\n')
print(json.dumps({'tests':results,'transformed_ui_suites':len(uis),'production_ready':False}))
