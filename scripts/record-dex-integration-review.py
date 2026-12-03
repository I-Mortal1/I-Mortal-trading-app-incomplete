"""Record verified candidate evidence and user-directed workstream state only."""
from pathlib import Path
import hashlib,json
root=Path(__file__).resolve().parents[1];review=root/'artifacts/uniswap-review-2026-10-26'
load=lambda p:json.loads(p.read_text(encoding='utf-8'))
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
software=load(review/'dex-execution-software-review-v2.json')
assert all(r['exit']==0 and r['pass']==178 and r['fail']==0 and r['skipped']==0 for r in software['tests'].values())
assert len(software['transformed_ui'])==3 and all(r['exit']==0 for r in software['transformed_ui'])
agent=review/'dex-execution-agent-v2';web=review/'dex-execution-web-v2'
ai=load(agent/'obfuscation-inventory.json');wi=load(web/'hardening-inventory.json')
for name,pin in ai['files'].items():assert sha(agent/name)==pin
for name,pin in ai['sources'].items():assert sha(root/'components/local-trading-agent'/name)==pin
for name,pin in wi['files'].items():assert sha(web/'wwwroot'/name)==pin
pendingpath=root/'deployment/wallet-live/activation.pending.json';pending=load(pendingpath)
pending['integration_workstream']={'updated_on':'2026-10-27','active':'dex','cex_integration_work':'on-hold-at-user-request','cex_applications_submitted':False,'live_activation_enabled':False}
pending['cex_broker_policy_v4_candidate']['work_on_hold']=True
pending['cex_broker_policy_v4_candidate']['agent_and_web_artifacts_superseded_by']='dex_execution_preparation_candidate'
pending['dex_execution_preparation_candidate']={'scope':'tested-local-candidate-not-installed-production-runtime','verification':'artifacts/uniswap-review-2026-10-26/dex-execution-software-review-v2.json','implementation_review':'deployment/wallet-live/dex-integration-next-steps-2026-10-27.txt','source_tests':178,'transformed_tests':178,'transformed_ui_suites':3,'evm_simulated_approval_bundle_required':True,'jupiter_protected_order_execute_required':True,'raydium_input_token_account_required':True,'user_wallet_network_gas':True,'gas_markup_units':'0','protected_executors_installed':False,'replacement_uniswap_key_enrolled':False,'installed_on_vm':False,'production_ready':False,'live_signing_enabled':False}
pendingpath.write_text(json.dumps(pending,indent=2)+'\n')
files=['components/local-trading-agent/src/dex.mjs','components/local-trading-agent/src/evm-driver.mjs','components/local-trading-agent/src/runtime.mjs','components/local-trading-agent/src/connection-reliability.mjs','components/account-authentication-host/wwwroot/native-trading-bridge.mjs','components/local-trading-agent/tests/run.mjs']
report={'scope':'DEX-candidate-continuation-only','cex_work':'on-hold','source_sha256':{n:sha(root/n) for n in files},'candidate_pins_current':True,'software_review':str((review/'dex-execution-software-review-v2.json').relative_to(root)),'software_review_sha256':sha(review/'dex-execution-software-review-v2.json'),'local_agent_obfuscated_modules':len(ai['transformed']),'web_obfuscated_files':wi['transformedFiles'],'native_executor_ports_are_installed':False,'private_signing_key_export_added':False,'real_credentials_enrolled':False,'transactions_signed_or_broadcast':False,'production_ready':False,'live_enabled':False,'platform_acceptance':{'Windows':'shared source and source software checks only; no native hardware acceptance','Linux':'source/transformed Node software checks only; no VM installation','Android':'shared web candidate only; no new APK or physical-device checks','iOS':'no new native build/device acceptance','macOS':'no new native/extension build/device acceptance'},'v1_candidate_superseded':True}
with (review/'dex-integration-continuation-review-v2.json').open('x',encoding='utf-8') as f:f.write(json.dumps(report,indent=2)+'\n')
print(json.dumps({'cex_work':'on-hold','source_tests':178,'transformed_tests':178,'transformed_ui_suites':3,'live_enabled':False}))
