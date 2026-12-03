import base64,hashlib,importlib.util,json,tempfile,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('inputs',Path(__file__).with_name('dotnet_release_inputs.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
 def test_public_source_and_bom_manifest(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);source=root/'Source.cs';source.write_text('class PublicSource {}');manifest=root/'manifest.txt';manifest.write_text(str(source)+'\n',encoding='utf-8-sig')
   r=m.audit_sources(manifest);self.assertEqual(r['files_checked'],1);self.assertIn(hashlib.sha256(source.read_bytes()).hexdigest(),r['source_path_hash_to_content_hash'].values())
 def test_encoded_private_source_rejected_without_values(self):
  # An empty algorithm identifier makes this a structural canary, never a usable key.
  canary = bytes.fromhex('302702010030000420') + b'X' * 32
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);source=root/'Source.cs';source.write_bytes(b'class Test { const string Ordinary="'+base64.b64encode(canary)+b'"; }');manifest=root/'manifest.txt';manifest.write_text(str(source))
   with self.assertRaisesRegex(ValueError,'ENCODED_PRIVATE_MATERIAL_IN_RELEASE'):m.audit_sources(manifest)
 def test_relative_source_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);manifest=root/'manifest.txt';manifest.write_text('relative.cs')
   with self.assertRaisesRegex(ValueError,'SOURCE_MANIFEST_INVALID'):m.audit_sources(manifest)
 def test_linked_source_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);manifest=root/'manifest.txt'
   target=root/'Target.cs';target.write_text('class T {}');link=root/'Link.cs'
   try:link.symlink_to(target)
   except OSError as error:
    if getattr(error,'winerror',None)!=1314:raise
    self.skipTest('Windows process lacks symlink creation privilege')
   manifest.write_text(str(link))
   with self.assertRaisesRegex(ValueError,'UNLINKED_INPUT_REQUIRED'):m.audit_sources(manifest)
 def test_publish_text_checked_and_binary_coverage_explicit(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);(root/'Host.dll').write_bytes(b'SYNTHETIC BINARY');(root/'Host.deps.json').write_text('{}')
   r=m.audit_publish(root);self.assertEqual(r['text_files_checked'],1);self.assertEqual(r['binary_or_other_files_not_content_scanned'],1)
 def test_private_debug_source_publish_files_rejected(self):
  for name in ('mapping.txt','Host.pdb','.env.production','private.key','Source.cs','credentials.json'):
   with self.subTest(name=name),tempfile.TemporaryDirectory() as d:
    root=Path(d);(root/name).write_text('synthetic')
    with self.assertRaisesRegex(ValueError,'PRIVATE_OR_SOURCE_PUBLISH_FILE'):m.audit_publish(root)
 def test_private_encoded_publish_asset_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);(root/'ordinary.json').write_text(json.dumps({'ordinary':base64.b64encode(b'{"kty":"OKP","d":"SENSITIVE_TEST_CANARY"}').decode()}))
   with self.assertRaisesRegex(ValueError,'ENCODED_PRIVATE_MATERIAL_IN_RELEASE') as caught:m.audit_publish(root)
   self.assertNotIn('SENSITIVE_TEST_CANARY',str(caught.exception))
 def test_xml_asset_formats_cannot_bypass_encoded_guard(self):
  for suffix in ('.config','.xaml','.svg'):
   with self.subTest(suffix=suffix),tempfile.TemporaryDirectory() as d:
    root=Path(d);encoded=base64.b64encode(b'{"kty":"OKP","d":"SENSITIVE_TEST_CANARY"}');(root/('ordinary'+suffix)).write_bytes(b'<metadata>'+encoded+b'</metadata>')
    with self.assertRaisesRegex(ValueError,'ENCODED_PRIVATE_MATERIAL_IN_RELEASE'):m.audit_publish(root)
 def test_incomplete_scan_rejects_publish(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);(root/'ordinary.txt').write_bytes(b'['*65+b'0'+b']'*65)
   with self.assertRaisesRegex(ValueError,'RELEASE_CONTENT_SCAN_INCOMPLETE'):m.audit_publish(root)
 def test_shared_release_targets_are_imported(self):
  import xml.etree.ElementTree as ET
  root=Path(__file__).resolve().parents[2];props=ET.parse(root/'build/ReleaseHardening.props').getroot();self.assertTrue(any('ReleaseContentGuard.targets' in row.get('Project','') for row in props.findall('Import')))
  targets=ET.parse(root/'build/ReleaseContentGuard.targets').getroot();rows={row.get('Name'):row for row in targets.findall('Target')};self.assertEqual(rows['IMortalCheckReleaseSources'].get('BeforeTargets'),'CoreCompile');self.assertEqual(rows['IMortalCheckReleasePublishContent'].get('AfterTargets'),'Publish')
 def test_core_default_keeps_modules_for_managed_transformation(self):
  import xml.etree.ElementTree as ET
  root=Path(__file__).resolve().parents[2];project=ET.parse(root/'src/I-Mortal.TrustBroker.csproj').getroot()
  for setting in ('PublishTrimmed','PublishSingleFile','SelfContained'):
   self.assertEqual(project.findtext('./PropertyGroup/'+setting),'false')
  self.assertTrue(any('ReleaseHardening.props' in row.get('Project','') for row in project.findall('Import')))
if __name__=='__main__':unittest.main()
