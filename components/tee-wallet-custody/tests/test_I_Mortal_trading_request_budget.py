"""I_Mortal local checkpoint tests. Public stubs, no keys/hardware/network."""
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from contextlib import contextmanager
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from imortal_custody.common import CustodyDenied,canonical
import imortal_custody.trading_request_budget as budgets
import imortal_custody.snp_runtime as runtime_module
from imortal_custody.trading_gateway import TradingGatewayProtocol
from imortal_custody.trading_operations import ProtectedTradingOperations
from imortal_custody.snp_runtime import SnpTradingRuntime

class I_MortalRequestBudget(unittest.TestCase):
 def setUp(self):
  self.time=0.0;self.clock=patch.object(budgets,'_monotonic',side_effect=lambda:self.time);self.clock.start();self.addCleanup(self.clock.stop)
 def wire(self):return canonical({'request':{'venue_id':'kraken','action':'exchange.status'},'challenge':{'scope':{'subject':dict(zip(('account_ref','device_ref','session_ref','grant_ref'),[c*64 for c in 'abcd'])),'workload_digest':'a'*64},'nonce':'b'*64,'issued_at':1000},'root_receipt':{},'vendor_token':{}})
 def gateway(self,peer=None,execute=None,clock=None):
  state={'effects':0,'peers':0};workflow=object.__new__(ProtectedTradingOperations);workflow.now=clock or (lambda:1000)
  def default_execute(**kwargs):state['effects']+=1;state['authorize']=kwargs['channel_authorize'];kwargs['channel_authorize']();return {'public':'result'}
  workflow.execute=execute or default_execute
  def current(*_):state['peers']+=1;return peer() if peer else True
  return TradingGatewayProtocol(workflow=workflow,peer_authority=SimpleNamespace(is_current=current)),state
 def test_exact_deadline_retires_and_never_revives(self):
  budget=budgets.new_trading_budget();self.time=10
  with self.assertRaises(CustodyDenied):budget.check()
  self.time=0
  with self.assertRaises(CustodyDenied):budget.check()
 def test_retired_budget_does_not_read_clock(self):
  budget=budgets.new_trading_budget();budget.retire()
  with patch.object(budgets,'_monotonic',side_effect=AssertionError('unread')):
   with self.assertRaises(CustodyDenied):budget.check()
 def test_invalid_or_backward_clocks_deny(self):
  for value in (True,-1,float('nan'),float('inf')):
   self.time=value
   with self.assertRaises(CustodyDenied):budgets.new_trading_budget()
  self.time=2;budget=budgets.new_trading_budget();self.time=1
  with self.assertRaises(CustodyDenied):budget.check()
 def test_late_peer_does_not_start_workflow(self):
  def peer():self.time=11;return True
  gateway,state=self.gateway(peer=peer)
  with self.assertRaises(CustodyDenied):gateway.handle(self.wire(),'c'*64)
  self.assertEqual(state['effects'],0)
 def test_late_workflow_clock_does_not_start_peer_check(self):
  def clock():self.time=11;return 1000
  gateway,state=self.gateway(clock=clock)
  with self.assertRaises(CustodyDenied):gateway.handle(self.wire(),'c'*64)
  self.assertEqual(state['peers'],0);self.assertEqual(state['effects'],0)
 def test_retained_channel_authorization_is_retired_after_success(self):
  gateway,state=self.gateway();self.assertEqual(gateway.handle(self.wire(),'c'*64),{'public':'result'});before=state['peers']
  with self.assertRaises(CustodyDenied):state['authorize']()
  self.assertEqual(state['peers'],before)
 def test_parent_budget_is_preserved_inside_later_child_request(self):
  parent=budgets.new_trading_budget();self.time=9
  def peer():self.time=11;return True
  gateway,state=self.gateway(peer=peer)
  with self.assertRaises(CustodyDenied):gateway.handle(self.wire(),'c'*64,request_current=parent.check)
  self.assertEqual(state['effects'],0)
 def runtime(self):
  runtime=object.__new__(SnpTradingRuntime);runtime.actions={'kraken':frozenset({'exchange.status'})};calls=[]
  runtime._check_release=lambda:None;runtime.peers=SimpleNamespace(is_current=lambda *_:True)
  runtime.root=Path(__file__).resolve().parent;runtime.releases=SimpleNamespace()
  runtime.attestation=SimpleNamespace(clock=lambda:1000,image='public-release',hardware=SimpleNamespace(path=str(runtime.root/'I_Mortal-public-worker'),sha='f'*64),policy='d'*64,channel='e'*64,verify=lambda *_a,**_k:None)
  runtime.factory=lambda:calls.append('factory');return runtime,calls
 def test_late_release_does_not_construct_private_workflow(self):
  runtime,calls=self.runtime()
  def release():self.time=11
  runtime._check_release=release
  with self.assertRaises(CustodyDenied):runtime.handle(self.wire(),'c'*64)
  self.assertEqual(calls,[])
 def test_late_attestation_does_not_construct_private_workflow(self):
  runtime,calls=self.runtime()
  def verify(*_a,**_k):self.time=11
  runtime.attestation.verify=verify
  with self.assertRaises(CustodyDenied):runtime.handle(self.wire(),'c'*64)
  self.assertEqual(calls,[])

 def test_parent_deadline_rejects_arbitrary_callable_before_invoking_it(self):
  calls=[];gateway,state=self.gateway()
  def callback():calls.append('called');return None
  with self.assertRaises(CustodyDenied):gateway.handle(self.wire(),'c'*64,request_current=callback)
  self.assertEqual(calls,[]);self.assertEqual(state['peers'],0);self.assertEqual(state['effects'],0)
 def test_parent_deadline_rejects_lookalike_bound_method_before_invocation(self):
  calls=[]
  class Other:
   def check(self):calls.append('called');return None
  gateway,state=self.gateway()
  with self.assertRaises(CustodyDenied):gateway.handle(self.wire(),'c'*64,request_current=Other().check)
  self.assertEqual(calls,[]);self.assertEqual(state['effects'],0)
 def test_retired_real_parent_budget_denies_before_peer_work(self):
  parent=budgets.new_trading_budget();parent.retire();gateway,state=self.gateway()
  with self.assertRaises(CustodyDenied):gateway.handle(self.wire(),'c'*64,request_current=parent.check)
  self.assertEqual(state['peers'],0);self.assertEqual(state['effects'],0)

 def test_peer_subject_is_detached_from_workflow_and_peer_mutation(self):
  seen=[];workflow=object.__new__(ProtectedTradingOperations);workflow.now=lambda:1000
  def peer(_fingerprint,subject,_now):seen.append(dict(subject));subject['account_ref']='f'*64;return True
  def execute(**kwargs):kwargs['challenge']['scope']['subject']['account_ref']='e'*64;kwargs['channel_authorize']();return {'public':'result'}
  workflow.execute=execute;gateway=TradingGatewayProtocol(workflow=workflow,peer_authority=SimpleNamespace(is_current=peer))
  self.assertEqual(gateway.handle(self.wire(),'c'*64),{'public':'result'});self.assertGreaterEqual(len(seen),3);self.assertTrue(all(subject['account_ref']=='a'*64 for subject in seen))
 def test_malformed_subject_denies_before_peer_or_workflow(self):
  import json
  body=json.loads(self.wire());body['challenge']['scope']['subject']={};gateway,state=self.gateway()
  with self.assertRaises(CustodyDenied):gateway.handle(canonical(body),'c'*64)
  self.assertEqual(state['peers'],0);self.assertEqual(state['effects'],0)

 def test_attestation_cannot_switch_factory_between_release_checkpoints(self):
  runtime,calls=self.runtime()
  def verify(*_a,**_k):runtime.factory=lambda:calls.append('replacement-factory')
  runtime.attestation.verify=verify
  with self.assertRaises(CustodyDenied):runtime.handle(self.wire(),'c'*64)
  self.assertEqual(calls,[])
 def test_peer_callback_cannot_replace_attestation_before_private_factory(self):
  runtime,calls=self.runtime()
  def peer(*_):runtime.attestation=SimpleNamespace(**vars(runtime.attestation));return True
  runtime.peers.is_current=peer
  with self.assertRaises(CustodyDenied):runtime.handle(self.wire(),'c'*64)
  self.assertEqual(calls,[])
 def test_workflow_authorization_retains_request_context_after_factory_entry(self):
  for mutate in (False,True):
   runtime,calls=self.runtime();workflow=object.__new__(ProtectedTradingOperations);workflow.attestation=runtime.attestation;workflow.platform='amd-sev-snp';workflow.channel=runtime.attestation.channel;workflow.authority=SimpleNamespace(policy=runtime.attestation.policy);workflow.handlers={'kraken':object()};workflow.now=lambda:1000
   def execute(**kwargs):
    if mutate:runtime.factory=lambda:None
    kwargs['channel_authorize']();calls.append('inert-workflow-progress');return {'public':'result'}
   workflow.execute=execute
   @contextmanager
   def factory():yield workflow
   runtime.factory=factory
   if mutate:
    with self.assertRaises(CustodyDenied):runtime.handle(self.wire(),'c'*64)
    self.assertEqual(calls,[])
   else:self.assertEqual(runtime.handle(self.wire(),'c'*64),{'public':'result'});self.assertEqual(calls,['inert-workflow-progress'])

 def test_permission_change_between_checkpoints_stops_private_factory(self):
  runtime,calls=self.runtime()
  def verify(*_a,**_k):runtime.actions={'kraken':frozenset({'exchange.permissions'})}
  runtime.attestation.verify=verify
  with self.assertRaises(CustodyDenied):runtime.handle(self.wire(),'c'*64)
  self.assertEqual(calls,[])

 def test_invalid_public_requests_deny_before_release_tree_verification(self):
  import json
  bad_venue=json.loads(self.wire());bad_venue['request']['venue_id']='unknown'
  bad_action=json.loads(self.wire());bad_action['request']['action']='wallet.swap'
  bad_subject=json.loads(self.wire());bad_subject['challenge']['scope']['subject']={}
  for wire in (b'not-json',b'{}',b'{"request":1,"request":2}',canonical(bad_venue),canonical(bad_action),canonical(bad_subject)):
   runtime,calls=self.runtime();release_calls=[];runtime._check_release=lambda:release_calls.append('release')
   with self.assertRaises(CustodyDenied):runtime.handle(wire,'c'*64)
   self.assertEqual(release_calls,[]);self.assertEqual(calls,[])
 def test_valid_public_request_still_requires_release_verification(self):
  runtime,calls=self.runtime();release_calls=[]
  def release():release_calls.append('release');raise CustodyDenied('SIGNED_IMMUTABLE_SNP_RUNTIME_REQUIRED')
  runtime._check_release=release
  with self.assertRaises(CustodyDenied):runtime.handle(self.wire(),'c'*64)
  self.assertEqual(release_calls,['release']);self.assertEqual(calls,[])
 def test_parser_overrun_cannot_start_release_verification(self):
  import json
  runtime,calls=self.runtime();release_calls=[];runtime._check_release=lambda:release_calls.append('release');wire=self.wire();body=json.loads(wire)
  def parser(_wire):self.time=11;return body
  with patch.object(runtime_module,'strict_json',side_effect=parser):
   with self.assertRaises(CustodyDenied):runtime.handle(wire,'c'*64)
  self.assertEqual(release_calls,[]);self.assertEqual(calls,[])

 def test_oversized_json_depth_stops_before_decoder_and_release_work(self):
  import json
  import imortal_custody.trading_json as parser
  runtime,calls=self.runtime();release_calls=[];runtime._check_release=lambda:release_calls.append('release');body=json.loads(self.wire());nested=0
  for _ in range(parser.MAX_DEPTH+1):nested=[nested]
  body['vendor_token']=nested
  with patch.object(parser,'_decode_json',side_effect=AssertionError('decoder must not run')) as decoder:
   with self.assertRaises(CustodyDenied):runtime.handle(canonical(body),'c'*64)
  decoder.assert_not_called();self.assertEqual(release_calls,[]);self.assertEqual(calls,[])

if __name__=='__main__':unittest.main(verbosity=2)
