"""I_Mortal public DEX capability tests only; no keys or acceptance fixtures."""
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from contextlib import ExitStack
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from imortal_custody.common import CustodyDenied,digest
from imortal_custody.dex_execution_admission import require_supported_dex_actions,snapshot_enabled_actions,DEX_VENUES,BINDING_VENUES
from imortal_custody.snp_runtime import SnpTradingRuntime
import imortal_custody.snp_runtime as runtime_module

class I_MortalDexAdmission(unittest.TestCase):
 def test_existing_evm_binding_lookup_is_not_financial_execution(self):
  scope={venue:frozenset({'platform.dex.binding'}) for venue in BINDING_VENUES};before=dict(scope);self.assertIsNone(require_supported_dex_actions(scope));self.assertEqual(scope,before)
 def test_all_listed_dex_financial_and_unsupported_read_actions_deny(self):
  for venue in DEX_VENUES:
   for action in ('exchange.order','exchange.cancel','exchange.status','exchange.probe','exchange.permissions','wallet.prepare-swap','wallet.swap','wallet.send','wallet.receive','wallet.provision'):
    with self.subTest(venue=venue,action=action),self.assertRaises(CustodyDenied):require_supported_dex_actions({venue:frozenset({action})})
 def test_non_evm_venues_cannot_borrow_binding_handler(self):
  for venue in DEX_VENUES-BINDING_VENUES:
   with self.assertRaises(CustodyDenied):require_supported_dex_actions({venue:frozenset({'platform.dex.binding'})})
 def test_unknown_actions_types_empty_or_mixed_profiles_deny(self):
  for value in (None,[],{'uniswap':set({'platform.dex.binding'})},{'uniswap':frozenset()},{'uniswap':frozenset({'platform.dex.binding','wallet.swap'})},{'uniswap':frozenset({1})}):
   with self.assertRaises(CustodyDenied):require_supported_dex_actions(value)
 def test_cex_policy_is_not_activated_or_changed_by_dex_helper(self):
  self.assertIsNone(require_supported_dex_actions({'kraken':frozenset({'exchange.permissions'})}))

 def test_runtime_allowlist_rejects_cex_actions_without_source(self):
  for venue in ('binance', 'bybit', 'coinbase', 'kucoin', 'lbank'):
   snapshot_enabled_actions({venue: frozenset({'exchange.probe', 'exchange.permissions'})})
   for action in ('exchange.order', 'exchange.cancel', 'exchange.status'):
    with self.subTest(venue=venue, action=action), self.assertRaises(CustodyDenied):
     snapshot_enabled_actions({venue: frozenset({action})})
  for venue in ('bitget', 'okx', 'robinhood'):
   with self.subTest(venue=venue), self.assertRaises(CustodyDenied):
    snapshot_enabled_actions({venue: frozenset({'exchange.probe'})})
  snapshot_enabled_actions({'kraken': frozenset({'exchange.order', 'exchange.cancel', 'exchange.status'})})
 def test_runtime_checks_dex_admission_before_any_factory_or_release_setup(self):
  calls=[]
  def gate(value):calls.append(value);raise CustodyDenied('SNP_RUNTIME_COMPOSITION_REQUIRED')
  actions={'uniswap':frozenset({'wallet.swap'})}
  with patch('imortal_custody.dex_execution_admission.require_supported_dex_actions',side_effect=gate):
   with self.assertRaises(CustodyDenied):SnpTradingRuntime(release_root='',release_wire={},release_verifier=None,attestation=None,workflow_factory=lambda:calls.append('factory'),peer_authority=None,enabled_actions=actions)
  self.assertEqual(calls,[actions])
  self.assertIsNot(calls[0],actions)

 def test_repeated_release_check_denies_broadened_actions_before_verifier(self):
  runtime=object.__new__(SnpTradingRuntime);runtime.actions={'uniswap':frozenset({'wallet.swap'})};calls=[]
  runtime.root=Path(__file__).resolve().parent;runtime.wire={};runtime.releases=SimpleNamespace(verify=lambda *_:calls.append('verify'))
  with self.assertRaises(CustodyDenied):runtime._check_release()
  self.assertEqual(calls,[])
 def test_request_with_broadened_actions_cannot_reach_release_or_factory(self):
  runtime=object.__new__(SnpTradingRuntime);runtime.actions={'jupiter':frozenset({'wallet.swap'})};calls=[]
  runtime.root=Path(__file__).resolve().parent;runtime.wire={};runtime.releases=SimpleNamespace(verify=lambda *_:calls.append('verify'));runtime.factory=lambda:calls.append('factory')
  with self.assertRaises(CustodyDenied):runtime.handle(b'{}','a'*64)
  self.assertEqual(calls,[])
 def test_release_verifier_callback_cannot_broaden_actions_before_return(self):
  runtime=object.__new__(SnpTradingRuntime);root=Path(__file__).resolve().parent;runtime.root=root;runtime.actions={'uniswap':frozenset({'platform.dex.binding'})}
  module=root/'I_Mortal-public-runtime.py';factory=root/'I_Mortal-public-factory.py';hardware=root/'I_Mortal-public-hardware';calls=[]
  runtime.wire={'payload':{'files':{p.name:'a'*64 for p in (module,factory,hardware)}}};runtime.attestation=SimpleNamespace(image='public-release',hardware=SimpleNamespace(path=str(hardware),sha='a'*64));runtime.factory=lambda:None
  def verify(*_):calls.append('verify');runtime.actions={'uniswap':frozenset({'wallet.swap'})};return {'release':'public-release','manifest_digest':digest(runtime.wire['payload'])}
  runtime.releases=SimpleNamespace(verify=verify)
  # Unsigned in-memory stubs exercise only guard placement. No files, keys,
  # actual mount proof, accepted runtime constructor or private factory involved.
  with patch.object(runtime_module,'__file__',str(module)),patch.object(runtime_module,'_factory_implementation',return_value=factory),patch.object(runtime_module.os,'ST_RDONLY',1,create=True),patch.object(runtime_module.os,'statvfs',return_value=SimpleNamespace(f_flag=1),create=True):
   with self.assertRaises(CustodyDenied):runtime._check_release()
  self.assertEqual(calls,['verify'])

 def artifact_fixture(self,include=True,outside=False,writable=False):
  runtime=object.__new__(SnpTradingRuntime);root=Path(__file__).resolve().parent;runtime.root=root;runtime.actions={'uniswap':frozenset({'platform.dex.binding'})}
  module=root/'I_Mortal-public-runtime.py';factory=root/'I_Mortal-public-factory.py';hardware=root/'I_Mortal-public-hardware';helper=(root.parent if outside else root)/'I_Mortal-public-admission.py'
  files=(module,factory,hardware,helper) if include and not outside else (module,factory,hardware)
  runtime.wire={'payload':{'files':{p.name:'a'*64 for p in files}}};runtime.attestation=SimpleNamespace(image='public-release',hardware=SimpleNamespace(path=str(hardware),sha='a'*64));runtime.factory=lambda:None;manifest_digest=digest(runtime.wire['payload']);runtime.releases=SimpleNamespace(verify=lambda *_:{'release':'public-release','manifest_digest':manifest_digest})
  stack=ExitStack();self.addCleanup(stack.close)
  stack.enter_context(patch.object(runtime_module,'loaded_runtime_artifacts',return_value=()))
  stack.enter_context(patch.object(runtime_module,'__file__',str(module)))
  stack.enter_context(patch.object(runtime_module,'_factory_implementation',side_effect=lambda function:factory if function is runtime.factory else helper))
  stack.enter_context(patch.object(runtime_module.os,'ST_RDONLY',1,create=True))
  stack.enter_context(patch.object(runtime_module.os,'statvfs',side_effect=lambda path:SimpleNamespace(f_flag=0 if writable and Path(path)==helper else 1),create=True))
  return runtime
 def test_missing_admission_artifact_cannot_pass_release_check(self):
  runtime=self.artifact_fixture(include=False)
  with self.assertRaises(CustodyDenied):runtime._check_release()
 def test_admission_artifact_outside_release_root_cannot_pass(self):
  runtime=self.artifact_fixture(outside=True)
  with self.assertRaises(CustodyDenied):runtime._check_release()
 def test_listed_readonly_admission_artifact_passes_only_stubbed_source_check(self):
  runtime=self.artifact_fixture();self.assertEqual(runtime._check_release()['release'],'public-release')
  runtime=self.artifact_fixture(writable=True)
  with self.assertRaises(CustodyDenied):runtime._check_release()

 def test_unlisted_loaded_module_cannot_pass_release_check(self):
  runtime=self.artifact_fixture();extra=runtime.root/'I_Mortal-unlisted-dependency.py'
  with patch.object(runtime_module,'loaded_runtime_artifacts',return_value=(extra,)):
   with self.assertRaises(CustodyDenied):runtime._check_release()
 def test_loaded_module_outside_release_cannot_pass_check(self):
  runtime=self.artifact_fixture();extra=runtime.root.parent/'I_Mortal-outside-dependency.py'
  with patch.object(runtime_module,'loaded_runtime_artifacts',return_value=(extra,)):
   with self.assertRaises(CustodyDenied):runtime._check_release()

 def test_verifier_cannot_promote_unlisted_helper_by_mutating_live_manifest(self):
  runtime=self.artifact_fixture(include=False);expected=digest(runtime.wire['payload']);helper=runtime.root/'I_Mortal-public-admission.py'
  def verify(*_):runtime.wire['payload']['files'][helper.name]='a'*64;return {'release':'public-release','manifest_digest':expected}
  runtime.releases=SimpleNamespace(verify=verify)
  with self.assertRaises(CustodyDenied):runtime._check_release()
 def test_release_result_must_identify_the_verified_manifest_digest(self):
  reads=[]
  class Active:
   def __eq__(self,other):reads.append('eq');return True
   def __ne__(self,other):reads.append('ne');return False
  for result in ({'release':'public-release'},{'release':'public-release','manifest_digest':'wrong'},{'release':'public-release','manifest_digest':Active()}):
   runtime=self.artifact_fixture();runtime.releases=SimpleNamespace(verify=lambda *_:result)
   with self.assertRaises(CustodyDenied):runtime._check_release()
  self.assertEqual(reads,[])
 def test_verifier_argument_mutation_cannot_change_local_manifest_snapshot(self):
  runtime=self.artifact_fixture()
  def verify(_root,wire):wire['payload']['files']['I_Mortal-injected.py']='b'*64;return {'release':'public-release','manifest_digest':digest(wire['payload'])}
  runtime.releases=SimpleNamespace(verify=verify)
  with self.assertRaises(CustodyDenied):runtime._check_release()

 def test_verifier_cannot_replace_release_context_objects_during_check(self):
  for field in ('factory','attestation','hardware','releases','root'):
   runtime=self.artifact_fixture();expected=digest(runtime.wire['payload'])
   def verify(*_):
    if field=='factory':runtime.factory=lambda:None
    elif field=='attestation':runtime.attestation=SimpleNamespace(image=runtime.attestation.image,hardware=runtime.attestation.hardware)
    elif field=='hardware':runtime.attestation.hardware=SimpleNamespace(path=runtime.attestation.hardware.path,sha=runtime.attestation.hardware.sha)
    elif field=='releases':runtime.releases=SimpleNamespace(verify=lambda *_:None)
    else:runtime.root=Path(str(runtime.root))
    return {'release':'public-release','manifest_digest':expected}
   runtime.releases=SimpleNamespace(verify=verify)
   with self.subTest(field=field),self.assertRaises(CustodyDenied):runtime._check_release()
 def test_worker_path_cannot_change_to_another_listed_artifact_during_check(self):
  runtime=self.artifact_fixture();expected=digest(runtime.wire['payload'])
  def verify(*_):runtime.attestation.hardware.path=str(runtime.root/'I_Mortal-public-admission.py');return {'release':'public-release','manifest_digest':expected}
  runtime.releases=SimpleNamespace(verify=verify)
  with self.assertRaises(CustodyDenied):runtime._check_release()

 def test_enabled_action_snapshot_is_closed_and_detached(self):
  source={'kraken':frozenset({'exchange.status'})};copy=snapshot_enabled_actions(source);source['kraken']=frozenset({'exchange.order'});self.assertEqual(copy['kraken'],frozenset({'exchange.status'}))
  with self.assertRaises(TypeError):copy['kraken']=frozenset({'exchange.order'})
 def test_unknown_and_active_permission_labels_deny_without_hooks(self):
  reads=[]
  class Active:
   def __hash__(self):reads.append('hash');return 1
   def __eq__(self,other):reads.append('eq');return False
  labels=frozenset({Active()});reads.clear()
  for value in ({'unknown':frozenset({'exchange.status'})},{'kraken':frozenset({'unknown'})},{'kraken':labels}):
   with self.assertRaises(CustodyDenied):snapshot_enabled_actions(value)
  self.assertEqual(reads,[])
 def test_enabled_actions_cannot_change_during_release_verification(self):
  runtime=self.artifact_fixture();runtime.actions={'kraken':frozenset({'exchange.status'})};expected=digest(runtime.wire['payload'])
  def verify(*_):runtime.actions={'kraken':frozenset({'exchange.order'})};return {'release':'public-release','manifest_digest':expected}
  runtime.releases=SimpleNamespace(verify=verify)
  with self.assertRaises(CustodyDenied):runtime._check_release()

if __name__=='__main__':unittest.main(verbosity=2)
