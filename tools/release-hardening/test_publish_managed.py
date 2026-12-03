"""Transaction guards with synthetic transform outputs; not runtime acceptance."""
import base64,hashlib,importlib.util,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('publish',Path(__file__).with_name('publish_managed.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name);self.publish=self.root/'publish';self.publish.mkdir();(self.publish/'I-Mortal.TrustBroker.dll').write_bytes(b'SYNTHETIC INPUT');self.private=self.root/'private'
 def fake(self,command,**kwargs):
  source=Path(command[command.index('--source')+1]);output=Path(command[command.index('--output')+1]);output.mkdir();name='I-Mortal.TrustBroker.dll';raw=(source/name).read_bytes();changed=raw+b' SYNTHETIC TRANSFORM';(output/name).write_bytes(changed)
  inventory={'scope':'unsigned-native-obfuscation-candidate-only','tool':'Obfuscar 2.2.50','profile':'core',
    'transformer_executable_sha256':'a'*64,'transformer_uses_retained_input_paths':True,
    'captured_build_input_sha256':m.snapshot(source),
    'modules':{name:{'source':hashlib.sha256(raw).hexdigest(),'candidate':hashlib.sha256(changed).hexdigest()}}}
  inventory.update({flag:False for flag in ('contains_synthetic_test_assembly','private_maps_in_candidate','transformed_runtime_tests_passed','hardware_attestation_verified','release_approved','production_ready','live_signing_enabled')})
  (output/'native-obfuscation-inventory.json').write_text(json.dumps(inventory))
 def run_transform(self):return m.transform(self.publish,'core',self.root/'tool',self.root/'framework',self.private,tool_sha256='a'*64)
 def test_only_complete_transform_is_published_without_maps(self):
  with patch.object(m.subprocess,'run',side_effect=self.fake):result=self.run_transform()
  self.assertEqual(result['transformed_modules'],1);self.assertFalse(result['release_approved']);self.assertTrue((self.publish/'native-obfuscation-inventory.json').exists());self.assertFalse(any(p.name=='Mapping.txt' for p in self.publish.rglob('*')))
 def test_tool_failure_preserves_original(self):
  before=m.snapshot(self.publish)
  with patch.object(m.subprocess,'run',side_effect=RuntimeError('synthetic failure')):
   with self.assertRaises(RuntimeError):self.run_transform()
  self.assertEqual(m.snapshot(self.publish),before)
 def test_private_asset_denied_before_transform(self):
  (self.publish/'ordinary.json').write_text(json.dumps({'ordinary':base64.b64encode(b'{"kty":"OKP","d":"SENSITIVE_TEST_CANARY"}').decode()}))
  with patch.object(m.subprocess,'run') as run:
   with self.assertRaisesRegex(ValueError,'ENCODED_PRIVATE_MATERIAL_IN_RELEASE'):self.run_transform()
   run.assert_not_called()
 def test_repeated_or_overlapping_publish_denied(self):
  with patch.object(m.subprocess,'run',side_effect=self.fake):self.run_transform()
  with self.assertRaisesRegex(ValueError,'FRESH_UNHARDENED_PUBLISH_REQUIRED'):self.run_transform()
  with self.assertRaisesRegex(ValueError,'PRIVATE_MAPS_OUTSIDE_PUBLISH_REQUIRED'):m.transform(self.publish,'core',self.root/'tool',self.root/'framework',self.publish/'private')
 def test_failed_install_restores_original(self):
  original=m.os.replace;before=m.snapshot(self.publish)
  def replace(source,dest):
   if Path(source).name=='candidate':raise OSError('synthetic install failure')
   return original(source,dest)
  with patch.object(m.subprocess,'run',side_effect=self.fake),patch.object(m.os,'replace',side_effect=replace):
   with self.assertRaises(OSError):self.run_transform()
  self.assertEqual(m.snapshot(self.publish),before);self.assertEqual(list(self.root.glob('.imortal-managed-publish-*')),[])
 def test_installed_mutation_restores_original(self):
  original=m.os.replace;before=m.snapshot(self.publish)
  def replace(source,dest):
   result=original(source,dest)
   if Path(source).name=='candidate':(Path(dest)/'I-Mortal.TrustBroker.dll').write_bytes(b'PUBLIC CORRUPTION')
   return result
  with patch.object(m.subprocess,'run',side_effect=self.fake),patch.object(m.os,'replace',side_effect=replace):
   with self.assertRaisesRegex(ValueError,'INSTALLED_PUBLISH_CONTENT_MISMATCH'):self.run_transform()
  self.assertEqual(m.snapshot(self.publish),before);self.assertEqual(list(self.root.glob('.imortal-managed-publish-*')),[])
 def test_installed_content_audit_failure_restores_original(self):
  original=m.os.replace;before=m.snapshot(self.publish)
  def replace(source,dest):
   result=original(source,dest)
   if Path(source).name=='candidate':(Path(dest)/'Source.cs').write_bytes(b'PUBLIC SOURCE')
   return result
  with patch.object(m.subprocess,'run',side_effect=self.fake),patch.object(m.os,'replace',side_effect=replace):
   with self.assertRaisesRegex(ValueError,'PRIVATE_OR_SOURCE_PUBLISH_FILE'):self.run_transform()
  self.assertEqual(m.snapshot(self.publish),before)
 def test_changed_backup_preserved_without_deleting_installed_output(self):
  original=m.os.replace
  def replace(source,dest):
   result=original(source,dest)
   if Path(source).name=='candidate':
    (Path(source).parent/'original/I-Mortal.TrustBroker.dll').write_bytes(b'PUBLIC BACKUP CHANGE')
    (Path(dest)/'I-Mortal.TrustBroker.dll').write_bytes(b'PUBLIC INSTALLED CHANGE')
   return result
  with patch.object(m.subprocess,'run',side_effect=self.fake),patch.object(m.os,'replace',side_effect=replace):
   with self.assertRaisesRegex(ValueError,'PUBLISH_ROLLBACK_REVIEW_REQUIRED'):self.run_transform()
  holders=list(self.root.glob('.imortal-managed-publish-*'));self.assertEqual(len(holders),1)
  self.assertEqual((holders[0]/'original/I-Mortal.TrustBroker.dll').read_bytes(),b'PUBLIC BACKUP CHANGE')
  self.assertEqual((self.publish/'I-Mortal.TrustBroker.dll').read_bytes(),b'PUBLIC INSTALLED CHANGE')
 def test_failed_rollback_keeps_original_backup(self):
  original=m.os.replace
  def replace(source,dest):
   if Path(source).name in ('candidate','original'):raise OSError('synthetic failure')
   return original(source,dest)
  with patch.object(m.subprocess,'run',side_effect=self.fake),patch.object(m.os,'replace',side_effect=replace):
   with self.assertRaisesRegex(ValueError,'PUBLISH_ROLLBACK_REVIEW_REQUIRED'):self.run_transform()
  holders=list(self.root.glob('.imortal-managed-publish-*'));self.assertEqual(len(holders),1);self.assertEqual((holders[0]/'original/I-Mortal.TrustBroker.dll').read_bytes(),b'SYNTHETIC INPUT')
 def test_interrupt_before_candidate_install_restores_original(self):
  original=m.os.replace;before=m.snapshot(self.publish)
  def replace(source,dest):
   if Path(source).name=='candidate':raise KeyboardInterrupt('public fixture')
   return original(source,dest)
  with patch.object(m.subprocess,'run',side_effect=self.fake),patch.object(m.os,'replace',side_effect=replace):
   with self.assertRaises(KeyboardInterrupt):self.run_transform()
  self.assertEqual(m.snapshot(self.publish),before);self.assertEqual(list(self.root.glob('.imortal-managed-publish-*')),[])
 def test_interrupt_after_first_rename_restores_original(self):
  original=m.os.replace;before=m.snapshot(self.publish)
  def replace(source,dest):
   result=original(source,dest)
   if Path(dest).name=='original':raise KeyboardInterrupt('public fixture')
   return result
  with patch.object(m.subprocess,'run',side_effect=self.fake),patch.object(m.os,'replace',side_effect=replace):
   with self.assertRaises(KeyboardInterrupt):self.run_transform()
  self.assertEqual(m.snapshot(self.publish),before);self.assertEqual(list(self.root.glob('.imortal-managed-publish-*')),[])
 def test_interrupt_after_install_preserves_backup_for_review(self):
  original=m.os.replace
  def replace(source,dest):
   result=original(source,dest)
   if Path(source).name=='candidate':raise KeyboardInterrupt('public fixture')
   return result
  with patch.object(m.subprocess,'run',side_effect=self.fake),patch.object(m.os,'replace',side_effect=replace):
   with self.assertRaisesRegex(ValueError,'PUBLISH_ROLLBACK_REVIEW_REQUIRED'):self.run_transform()
  holders=list(self.root.glob('.imortal-managed-publish-*'));self.assertEqual(len(holders),1)
  self.assertEqual((holders[0]/'original/I-Mortal.TrustBroker.dll').read_bytes(),b'SYNTHETIC INPUT')
 def test_interrupt_during_rollback_preserves_backup(self):
  original=m.os.replace
  def replace(source,dest):
   if Path(source).name=='candidate':raise OSError('public fixture')
   if Path(source).name=='original':raise SystemExit('public fixture')
   return original(source,dest)
  with patch.object(m.subprocess,'run',side_effect=self.fake),patch.object(m.os,'replace',side_effect=replace):
   with self.assertRaisesRegex(ValueError,'PUBLISH_ROLLBACK_REVIEW_REQUIRED'):self.run_transform()
  holders=list(self.root.glob('.imortal-managed-publish-*'));self.assertEqual(len(holders),1)
  self.assertEqual((holders[0]/'original/I-Mortal.TrustBroker.dll').read_bytes(),b'SYNTHETIC INPUT')
 def test_source_change_before_swap_prevents_publication(self):
  def change(command,**kwargs):self.fake(command,**kwargs);(self.publish/'I-Mortal.TrustBroker.dll').write_bytes(b'CHANGED PUBLIC INPUT')
  with patch.object(m.subprocess,'run',side_effect=change):
   with self.assertRaisesRegex(ValueError,'PUBLISH_INPUT_CHANGED'):self.run_transform()
  self.assertEqual((self.publish/'I-Mortal.TrustBroker.dll').read_bytes(),b'CHANGED PUBLIC INPUT')
 def test_staged_content_changes_preserve_original(self):
  (self.publish/'dependency.dll').write_bytes(b'SYNTHETIC DEPENDENCY')
  before=m.snapshot(self.publish);audit=m.content.audit_publish
  for kind in ('module','dependency','receipt','added','deleted'):
   with self.subTest(kind=kind):
    def corrupt(root):
     if Path(root).name=='candidate':
      target=Path(root)/{'module':'I-Mortal.TrustBroker.dll','dependency':'dependency.dll',
        'receipt':'native-obfuscation-inventory.json','added':'extra.dll','deleted':'dependency.dll'}[kind]
      if kind=='deleted':target.unlink()
      else:target.write_bytes(b'{}' if kind=='receipt' else b'SYNTHETIC CORRUPTION')
     return audit(root)
    with patch.object(m.subprocess,'run',side_effect=self.fake),patch.object(m.content,'audit_publish',side_effect=corrupt):
     with self.assertRaisesRegex(ValueError,'STAGED_PUBLISH_CONTENT_MISMATCH'):self.run_transform()
    self.assertEqual(m.snapshot(self.publish),before)
    self.assertEqual(list(self.root.glob('.imortal-managed-publish-*')),[])
 def test_linked_transformed_module_is_rejected(self):
  before=m.snapshot(self.publish)
  def linked(command,**kwargs):
   self.fake(command,**kwargs);output=Path(command[command.index('--output')+1]);target=output/'I-Mortal.TrustBroker.dll';copy=output/'linked-copy.dll';copy.hardlink_to(target)
  with patch.object(m.subprocess,'run',side_effect=linked):
   with self.assertRaisesRegex(ValueError,'BOUNDED_REGULAR_INPUT_REQUIRED'):self.run_transform()
  self.assertEqual(m.snapshot(self.publish),before)
 def test_explicit_tool_pin_required_without_subprocess(self):
  with patch.object(m.subprocess,'run') as run:
   with self.assertRaisesRegex(ValueError,'EXPLICIT_TRANSFORMER_PIN_REQUIRED'):
    m.transform(self.publish,'core',self.root/'tool',self.root/'framework',self.private)
   run.assert_not_called()
 def test_tool_pin_forwarded_exactly(self):
  def verify(command,**kwargs):
   self.assertEqual(command[command.index('--tool-sha256')+1],'a'*64);self.fake(command,**kwargs)
  with patch.object(m.subprocess,'run',side_effect=verify):self.run_transform()
 def test_inventory_identity_and_claim_tampering_preserves_publish(self):
  before=m.snapshot(self.publish)
  changes={'transformer_executable_sha256':'b'*64,'tool':'unapproved','scope':'approved',
    'transformer_uses_retained_input_paths':False,'captured_build_input_sha256':{},
    'contains_synthetic_test_assembly':True,'private_maps_in_candidate':True,
    'transformed_runtime_tests_passed':True,'hardware_attestation_verified':True,
    'release_approved':True,'production_ready':True,'live_signing_enabled':True}
  for field,value in changes.items():
   with self.subTest(field=field):
    def altered(command,**kwargs):
     self.fake(command,**kwargs);path=Path(command[command.index('--output')+1])/'native-obfuscation-inventory.json'
     doc=json.loads(path.read_text());doc[field]=value;path.write_text(json.dumps(doc))
    with patch.object(m.subprocess,'run',side_effect=altered),self.assertRaisesRegex(ValueError,'TRANSFORMATION_INVENTORY_BINDING_MISMATCH'):
     self.run_transform()
    self.assertEqual(m.snapshot(self.publish),before)
    self.assertEqual(list(self.root.glob('.imortal-managed-publish-*')),[])
 def test_duplicate_inventory_field_denied(self):
  before=m.snapshot(self.publish)
  def altered(command,**kwargs):
   self.fake(command,**kwargs);path=Path(command[command.index('--output')+1])/'native-obfuscation-inventory.json'
   path.write_text(path.read_text()[:-1]+',"production_ready":false}')
  with patch.object(m.subprocess,'run',side_effect=altered),self.assertRaisesRegex(ValueError,'AMBIGUOUS_TRANSFORMATION_INVENTORY'):
   self.run_transform()
  self.assertEqual(m.snapshot(self.publish),before)
 def test_nonfinite_inventory_field_denied(self):
  def altered(command,**kwargs):
   self.fake(command,**kwargs);path=Path(command[command.index('--output')+1])/'native-obfuscation-inventory.json'
   path.write_text(path.read_text()[:-1]+',"extra":NaN}')
  with patch.object(m.subprocess,'run',side_effect=altered),self.assertRaisesRegex(ValueError,'INVALID_TRANSFORMATION_INVENTORY'):
   self.run_transform()
if __name__=='__main__':unittest.main()
