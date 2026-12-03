"""I_Mortal public source-selection fixtures only; no native build/provider execution."""
import hashlib,json,os,tempfile,unittest
from unittest.mock import patch
from types import SimpleNamespace
from pathlib import Path
import I_Mortal_admission_preflight as m
ROOT=Path(__file__).resolve().parents[1]

class Tests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name).resolve()
  self.plan=json.loads((ROOT/m.PLAN).read_text());self.write(m.PLAN,json.dumps(self.plan))
  for scope,extension,symbol in m.SCOPES.values():(self.root/scope).mkdir(parents=True,exist_ok=True)
  self.fixture='components/tee-secret-runtime/tests/control_host_v2_fixture_adapter.c'
  self.write(self.fixture,'int imortal_control_host_v2_enroll(void *out){return 1;}')
 def write(self,name,text):
  path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text(text);return hashlib.sha256(path.read_bytes()).hexdigest()
 def save(self):self.write(m.PLAN,json.dumps(self.plan))
 def select(self,role,name,code,definition):
  pin=self.write(name,code);self.plan['selected_production_bindings'][role]={'source':name,'sha256':pin,'definition':definition};self.save()
 def test_pending_plan_reports_missing_real_bindings(self):
  row=m.inspect(self.root);self.assertTrue(row['plan_consistent']);self.assertFalse(row['source_bindings_complete'])
  self.assertEqual(row['test_only_control_adapter_definitions'],1);self.assertEqual(len(row['blockers']),len(m.SCOPES)+4)
 def test_known_test_fixture_cannot_be_selected(self):
  self.select('native_control_adapter',self.fixture,'int imortal_control_host_v2_enroll(void *out){return 1;}','imortal_control_host_v2_enroll')
  self.assertFalse(m.inspect(self.root)['plan_consistent'])
 def test_obvious_mock_file_cannot_be_selected(self):
  self.select('authentication_request_journal_v2','components/native-device-session-server/MockJournal.cs','class MockJournal : IAuthenticationRequestJournalV2 {}','MockJournal')
  self.assertFalse(m.inspect(self.root)['plan_consistent'])
 def test_paths_outside_exact_scope_are_rejected(self):
  for source in ['components/tee-secret-runtime/../outside.c','artifacts/production.c','components/tee-secret-runtime/tests/provider.c']:
   self.plan['selected_production_bindings']['native_control_adapter']={'source':source,'sha256':'1'*64,'definition':'imortal_control_host_v2_enroll'};self.save()
   self.assertFalse(m.inspect(self.root)['plan_consistent'])
 def test_flags_cannot_authorize_build_or_activation(self):
  for flag in m.FALSE_FLAGS:
   self.plan[flag]=True;self.save();row=m.inspect(self.root);self.assertFalse(row['plan_consistent']);self.assertFalse(row['build_allowed']);self.assertFalse(row['production_ready'])
   self.plan[flag]=False
 def test_each_platform_cannot_be_accepted_by_source_plan(self):
  for platform in self.plan['hardware_device_acceptance']:
   self.plan['hardware_device_acceptance'][platform]=True;self.save();self.assertFalse(m.inspect(self.root)['plan_consistent']);self.plan['hardware_device_acceptance'][platform]=False
 def test_source_patterns_in_comments_or_literals_are_not_candidates(self):
  self.write('components/native-device-session-server/ProductionBinding.cs','// class Fake : IAuthenticationRequestJournalV2 {}\nconst string note="class Fake : IAuthenticationRequestJournalV2 {}";')
  row=m.inspect(self.root);self.assertTrue(row['plan_consistent'])
  self.assertEqual(row['bindings'][1]['diagnostic_definition_candidates'],[])
 def test_even_complete_source_selection_cannot_grant_admission(self):
  for i,(role,(scope,extension,symbol)) in enumerate(m.SCOPES.items()):
   name=scope+'/ProductionBinding'+str(i)+extension
   definition=symbol if extension=='.c' else 'ProductionBinding'+str(i)
   code='int '+symbol+'(void *out){return 1;}' if extension=='.c' else 'class '+definition+' : '+symbol+' {}'
   self.select(role,name,code,definition)
  self.write('components/tee-secret-runtime/ProviderPorts.c',self.provider_source())
  row=m.inspect(self.root);self.assertTrue(row['plan_consistent']);self.assertTrue(row['source_bindings_complete'])
  self.assertFalse(row['completion_allowed']);self.assertFalse(row['build_allowed']);self.assertFalse(row['production_ready'])
  self.assertEqual(len(row['blockers']),3)
 def test_changed_selected_source_never_matches_old_pin(self):
  name='components/tee-secret-runtime/ProductionBinding.c'
  self.select('native_control_adapter',name,'int imortal_control_host_v2_enroll(void *out){return 1;}','imortal_control_host_v2_enroll')
  self.write(name,'int imortal_control_host_v2_enroll(void *out){return 0;}')
  row=m.inspect(self.root);self.assertTrue(row['plan_consistent']);self.assertFalse(row['bindings'][0]['selected_source_matches'])
 def test_duplicate_plan_fields_fail_closed(self):
  raw=json.dumps(self.plan);self.write(m.PLAN,raw.replace('{','{"build_allowed":true,',1))
  self.assertFalse(m.inspect(self.root)['plan_consistent'])
 def test_hardlinked_source_is_not_read_as_unique_evidence(self):
  name='components/tee-secret-runtime/ProductionBinding.c';self.write(name,'int public_value;')
  os.link(self.root/name,self.root/'second-link.c')
  with self.assertRaises(ValueError):m.read(self.root,name,1024)
 def test_replaced_open_handle_is_rejected_before_read(self):
  name='components/tee-secret-runtime/ProductionBinding.c';self.write(name,'int public_value;')
  self.write('other-public-input.c','different public input')
  original=os.open(self.root/'other-public-input.c',os.O_RDONLY)
  try:
   with patch.object(m.os,'open',return_value=os.dup(original)),patch.object(m.os,'fdopen',side_effect=AssertionError('unexpected file read')) as reader:
    with self.assertRaises(ValueError):m.read(self.root,name,1024)
    reader.assert_not_called()
  finally:os.close(original)
 def test_source_size_is_bounded_before_open(self):
  name='components/tee-secret-runtime/ProductionBinding.c';self.write(name,'public input over small test limit')
  with patch.object(m.os,'open',side_effect=AssertionError('oversized input opened')) as opened:
   with self.assertRaises(ValueError):m.read(self.root,name,4)
   opened.assert_not_called()
 def test_path_and_descriptor_ctime_semantics_are_compared_separately(self):
  name='components/tee-secret-runtime/ProductionBinding.c';self.write(name,'public test source')
  original=os.fstat
  def descriptor_stat(fd):
   value=original(fd)
   fields={key:getattr(value,key) for key in ['st_mode','st_nlink','st_ino','st_dev','st_size','st_mtime_ns','st_ctime_ns']}
   fields['st_ctime_ns']+=123
   return SimpleNamespace(**fields)
  with patch.object(m.os,'fstat',side_effect=descriptor_stat):self.assertEqual(m.read(self.root,name,1024),b'public test source')
 def test_source_added_after_discovery_invalidates_inventory(self):
  original=m.read;added=False
  def changing_read(root,relative,limit):
   nonlocal added
   raw=original(root,relative,limit)
   if relative==self.fixture and not added:
    added=True
    self.write('components/tee-secret-runtime/LateBinding.c','int imortal_control_host_v2_enroll(void *out){return 1;}')
   return raw
  with patch.object(m,'read',side_effect=changing_read):
   row=m.inspect(self.root)
  self.assertFalse(row['plan_consistent'])
  self.assertFalse(row['source_bindings_complete'])
  self.assertEqual(row['blockers'],['ADMISSION_PREFLIGHT_INPUT_INVALID'])
 def test_shared_source_changed_between_roles_invalidates_inventory(self):
  name='components/native-device-session-server/ProductionBinding.cs'
  self.select('authentication_request_journal_v2',name,
   'class ProductionBinding : IAuthenticationRequestJournalV2 {}','ProductionBinding')
  original=m.read;changed=False
  def changing_read(root,relative,limit):
   nonlocal changed
   raw=original(root,relative,limit)
   if relative==name and not changed:
    changed=True
    self.write(name,'class ChangedBinding : IAuthenticationRequestJournalV2 {}')
   return raw
  with patch.object(m,'read',side_effect=changing_read):row=m.inspect(self.root)
  self.assertFalse(row['plan_consistent'])
  self.assertFalse(row['source_bindings_complete'])
  self.assertEqual(row['blockers'],['ADMISSION_PREFLIGHT_INPUT_INVALID'])
 def test_reader_rejects_out_of_scope_paths_before_open(self):
  outside=self.root.parent/(self.root.name+'-public-canary.txt')
  outside.write_text('public canary');self.addCleanup(outside.unlink)
  self.write('unreviewed-public-input.txt','public canary')
  for name in (str(outside), '../'+outside.name, 'unreviewed-public-input.txt',
               'components/tee-secret-runtime/../tee-secret-runtime/LateBinding.c'):
   with self.subTest(path=name),patch.object(m.os,'open',side_effect=AssertionError('out-of-scope open')) as opened:
    with self.assertRaises(ValueError):m.read(self.root,name,1024)
    opened.assert_not_called()

 def provider_source(self):
  return '\n'.join('int '+symbol+'(void){return 0;}' for symbol in m.ENROLLMENT_PROVIDERS)
 def test_entry_definition_does_not_supply_mandatory_provider_ports(self):
  self.select('native_control_adapter','components/tee-secret-runtime/Entry.c',
   'int imortal_control_host_v2_enroll(void *out){return 1;}','imortal_control_host_v2_enroll')
  row=m.inspect(self.root)
  self.assertTrue(row['bindings'][0]['selected_source_matches'])
  self.assertFalse(row['source_bindings_complete'])
  self.assertFalse(row['native_enrollment_provider_definition_patterns_complete'])
  self.assertIn('NATIVE_ENROLLMENT_PROVIDER_DEFINITIONS_REQUIRED',row['blockers'])
 def test_provider_prototypes_comments_and_strings_do_not_count(self):
  self.write('components/tee-secret-runtime/Ports.c','\n'.join(
   'int '+symbol+'(void); /* int '+symbol+'(void){return 1;} */' for symbol in m.ENROLLMENT_PROVIDERS))
  row=m.inspect(self.root)
  self.assertTrue(row['plan_consistent'])
  self.assertTrue(all(not v['diagnostic_definition_candidates'] for v in row['native_enrollment_provider_definitions']))
 def test_duplicate_provider_definition_remains_incomplete(self):
  self.write('components/tee-secret-runtime/Ports.c',self.provider_source())
  self.write('components/tee-secret-runtime/Other.c','int '+m.ENROLLMENT_PROVIDERS[0]+'(void){return 0;}')
  row=m.inspect(self.root)
  self.assertFalse(row['native_enrollment_provider_definition_patterns_complete'])
  self.assertEqual(len(row['native_enrollment_provider_definitions'][0]['diagnostic_definition_candidates']),2)
 def test_test_only_provider_filenames_do_not_count(self):
  for name in ('test_ports.c','MockPorts.c','diagnostic_ports.c','sample_ports.c','fixture_ports.c'):
   self.write('components/tee-secret-runtime/'+name,self.provider_source())
  row=m.inspect(self.root)
  self.assertTrue(row['plan_consistent'])
  self.assertTrue(all(not v['diagnostic_definition_candidates'] for v in row['native_enrollment_provider_definitions']))
 def test_missing_one_provider_is_not_complete(self):
  self.write('components/tee-secret-runtime/Ports.c','\n'.join(
   'int '+symbol+'(void){return 0;}' for symbol in m.ENROLLMENT_PROVIDERS[:-1]))
  row=m.inspect(self.root)
  self.assertFalse(row['native_enrollment_provider_definition_patterns_complete'])
  self.assertFalse(row['native_enrollment_provider_definitions'][-1]['exactly_one_direct_definition'])
 def test_complete_provider_patterns_never_grant_runtime_authority(self):
  self.write('components/tee-secret-runtime/Ports.c',self.provider_source())
  row=m.inspect(self.root)
  self.assertTrue(row['native_enrollment_provider_definition_patterns_complete'])
  self.assertFalse(row['source_bindings_complete'])
  self.assertFalse(row['build_allowed']);self.assertFalse(row['live_signing_enabled'])
  self.assertFalse(row['independent_service_runtime_acceptance'])

 def test_staged_clients_are_inventoried_without_counting_as_production(self):
  for i,(role,(_,extension,symbol)) in enumerate(m.SCOPES.items()):
   if extension=='.cs':self.write(m.STAGED_SCOPE+'/Client'+str(i)+'.cs','class Client'+str(i)+' : '+symbol+' {}')
  row=m.inspect(self.root)
  self.assertTrue(row['plan_consistent'])
  self.assertTrue(all(len(v)==1 for v in row['unselected_staged_client_candidates'].values()))
  self.assertFalse(row['staged_candidates_are_production_bindings'])
  self.assertFalse(row['source_bindings_complete']);self.assertFalse(row['build_allowed'])
 def test_staged_candidate_path_cannot_be_selected_as_production(self):
  self.select('authentication_request_journal_v2',m.STAGED_SCOPE+'/Journal.cs',
   'class Journal : IAuthenticationRequestJournalV2 {}','Journal')
  self.assertFalse(m.inspect(self.root)['plan_consistent'])
 def test_staged_comments_and_test_filenames_do_not_count(self):
  self.write(m.STAGED_SCOPE+'/Notes.cs','// class NotReal : IAuthenticationRequestJournalV2 {}')
  self.write(m.STAGED_SCOPE+'/MockJournal.cs','class MockJournal : IAuthenticationRequestJournalV2 {}')
  row=m.inspect(self.root)
  self.assertTrue(row['plan_consistent']);self.assertFalse(any(row['unselected_staged_client_candidates'].values()))
 def test_staged_channel_pattern_never_grants_factory_acceptance(self):
  self.write(m.STAGED_SCOPE+'/Channel.cs','class Channel : I_MortalEnrolledPublicChannel {}')
  row=m.inspect(self.root)
  self.assertEqual(len(row['unselected_staged_native_channel_candidates']),1)
  self.assertFalse(row['source_bindings_complete']);self.assertFalse(row['independent_service_runtime_acceptance'])
 def test_late_staged_source_addition_invalidates_inventory(self):
  original=m.read;added=False
  def changing_read(root,relative,limit):
   nonlocal added
   raw=original(root,relative,limit)
   if relative==self.fixture and not added:
    added=True;self.write(m.STAGED_SCOPE+'/Late.cs','class Late : IAuthenticationRequestJournalV2 {}')
   return raw
  with patch.object(m,'read',side_effect=changing_read):row=m.inspect(self.root)
  self.assertFalse(row['plan_consistent']);self.assertFalse(row['source_bindings_complete'])
 def test_staged_source_count_is_bounded(self):
  for i in range(33):self.write(m.STAGED_SCOPE+'/Client'+str(i)+'.cs','class Empty {}')
  self.assertFalse(m.inspect(self.root)['plan_consistent'])

if __name__=='__main__':unittest.main(verbosity=2)
