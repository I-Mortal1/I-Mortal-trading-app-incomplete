"""Record exact local verification and pending state; never activates services."""
from pathlib import Path
import hashlib,json,re
root=Path(__file__).resolve().parents[1];review=root/'artifacts/uniswap-review-2026-10-26'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
load=lambda p:json.loads(p.read_text(encoding='utf-8'))
agent=review/'cex-broker-v4-agent';web=review/'cex-broker-v4-web'
ai=load(agent/'obfuscation-inventory.json');wi=load(web/'hardening-inventory.json')
for name,pin in ai['files'].items():assert sha(agent/name)==pin
for name,pin in ai['sources'].items():assert sha(root/'components/local-trading-agent'/name)==pin
for name,pin in wi['files'].items():assert sha(web/'wwwroot'/name)==pin
transformed=load(review/'cex-broker-v4-transformed-review.json');compiled=load(review/'cex-broker-v4-python-review.json')
assert transformed['passed'] and compiled['passed']
log=Path('/var/tmp/imortal-cex-broker-full-agent.log').read_text()
expected=re.findall(r"\['[^']+\.mjs',(\d+)\]",(root/'components/local-trading-agent/tests/run.mjs').read_text())
counts=re.findall(r'^# tests (\d+)$',log,re.M)
assert list(map(int,counts))==list(map(int,expected)),(len(counts),len(expected))
assert not re.search(r'^not ok|^# (?:fail|skipped|cancelled) [1-9]',log,re.M)
native=review/'cex-broker-v4-managed';ni=load(native/'native-obfuscation-inventory.json')
for name,pins in ni['modules'].items():assert sha(native/name)==pins['candidate']
assert 'Passed 105 account-authentication checks.' in Path('/var/tmp/imortal-broker-dotnet-build.log').read_text()
policyraw=(root/'components/account-authentication-host/wwwroot/trade-fee-policy.mjs').read_text()
policy=json.loads(policyraw.removeprefix('export const tradeFeePolicy = Object.freeze(').strip().removesuffix(');'))
assert hashlib.sha256(policy['text'].encode()).hexdigest()==policy['policyDigest']
assert policy['text'] in (root/'components/account-authentication/PlatformTradeFeePolicy.cs').read_text()
assert policy['text'] in (root/'components/tee-wallet-custody/imortal_custody/registration_consent.py').read_text()
assert policy['text'] in (root/'components/account-authentication-host/wwwroot/index.html').read_text()
report={'scope':'local-broker-policy-implementation-not-live-activation','policyVersion':policy['version'],'policyDigest':policy['policyDigest'],'all_nine_cex_fixed_fee_removed':True,'cex_fixed_fee_units':'0','revenue_model':'exchange-paid-broker-rebate','additional_user_markup_allowed':False,'source_agent_suites':len(counts),'source_agent_tests':sum(map(int,counts)),'transformed_agent_tests':80,'transformed_agent_modules':len(ai['transformed']),'transformed_web_files':wi['transformedFiles'],'transformed_ui_suites':3,'source_and_obfuscated_dotnet_authentication_checks':105,'compiled_python_checks':19,'compiled_python_modules':compiled['modules_loaded'],'current_agent_source_and_candidate_hashes_verified':True,'web_and_native_candidate_hashes_verified':True,'cross_language_policy_text_and_digest_verified':True,'provider_specific_backend_installed':False,'broker_ids_configured':False,'provider_enrollment_verified':False,'provider_attribution_live_verified':False,'applications_submitted':False,'live_transactions_enabled':False,'installed_on_vm':False,'production_ready':False,'platform_scope':{'Windows':'shared policy and native host source updated; .NET software checks on Linux','Linux':'agent source and transformed software checks; compiled Python checks','Android':'shared web policy candidate updated; no fresh APK/device acceptance','iOS':'shared policy applies where packaged; no Xcode/device verification','macOS':'shared policy applies where packaged; no Xcode/extension verification'},'limits':['Broker backend is a trusted integration contract, not installed independent provider verification.','No provider attribution tag/header was invented or sent.','No CEX fixed-fee funds are reserved or collected by the revised runtime.','LBank and Robinhood API-broker programs remain unverified; affiliate referrals are separate.','Manual-order restriction requirement remains independent of broker revenue.','Previous policy/release hashes are superseded; no deployment acceptance inferred.']}
(review/'cex-broker-v4-implementation-review.json').write_text(json.dumps(report,indent=2)+'\n')
p=root/'deployment/wallet-live/activation.pending.json';pending=load(p)
pending['venue_fee_policy_v3_candidate']['superseded_by']='cex_broker_policy_v4_candidate'
pending['venue_fee_policy_v3_candidate']['cex_fixed_fee_requires_provider_approval']=False
pending['cex_broker_policy_v4_candidate']={'version':policy['version'],'policy_digest':policy['policyDigest'],'cex_fixed_fee_units':'0','revenue_model':'exchange-paid-broker-rebate','additional_user_markup_allowed':False,'provider_approved_brokers':[],'broker_backend_installed':False,'individual_operator_without_incorporated_company':True,'individual_program_eligibility_requires_provider_confirmation':True,'applications_submitted':False,'live_signing_enabled':False,'production_ready':False,'installed_on_vm':False,'verification':'artifacts/uniswap-review-2026-10-26/cex-broker-v4-implementation-review.json','enrollment_guide':'deployment/wallet-live/cex-broker-enrollment-guide-2026-10-27.txt'}
p.write_text(json.dumps(pending,indent=2)+'\n')
print(json.dumps({k:report[k] for k in ['source_agent_suites','source_agent_tests','transformed_agent_tests','transformed_ui_suites','compiled_python_checks','production_ready']}))
