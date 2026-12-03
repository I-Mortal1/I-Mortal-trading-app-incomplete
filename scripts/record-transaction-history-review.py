"""Record exact tested transaction-history inputs. Does not approve a release."""
from pathlib import Path
import hashlib,json
root=Path(__file__).resolve().parents[1];review=root/'artifacts/uniswap-review-2026-10-26'
software=review/'transaction-history-software-review-v3.json'
report=json.loads(software.read_text())
assert all(x['fail']==0 and x['skipped']==0 for x in report['agent_delta_tests'].values())
assert all(x['exit']==0 for x in report['transformed_ui']) and len(report['transformed_ui'])==14
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
files=['components/account-authentication-host/AccountTransactions.cs','components/transaction-history-tests/Program.cs','components/account-authentication-host/wwwroot/transaction-view.mjs','components/account-authentication-host/wwwroot/wallet-transactions.js','components/account-authentication-host/wwwroot/wallet.html','components/account-authentication-host/wwwroot/wallet.css','components/account-authentication-host/wwwroot/native-trading-bridge.mjs','components/local-trading-agent/src/transaction-history.mjs','components/local-trading-agent/src/storage.mjs','components/local-trading-agent/src/runtime.mjs','components/local-trading-agent/src/service.mjs','components/local-trading-agent/src/chat-transactions.mjs','components/local-trading-agent/src/native-bridge.mjs','components/local-trading-agent/src/native-worker.mjs','components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt','components/apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift','scripts/test-transaction-history-final.py','deployment/wallet-live/transaction-history-implementation-2026-10-27.txt']
result={'scope':'offline-transaction-history-implementation-review','software_review_sha256':sha(software),'source_sha256':{f:sha(root/f) for f in files},'read_only_web_history':True,'encrypted_native_history':True,'durable_pre_submission_record_required':True,'incoming_and_fee_reconciliation_source_installed':False,'protected_pre_broadcast_hash_persistence_accepted':False,'fresh_native_platform_builds_accepted':False,'production_ready':False,'live_signing_enabled':False}
with (review/'transaction-history-implementation-review-v3.json').open('x') as stream:stream.write(json.dumps(result,indent=2)+'\n')
print('Recorded transaction-history candidate inputs; production remains disabled.')
