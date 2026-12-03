"""Cross-platform ELF profile policy tests; not platform/device acceptance."""
import importlib.util
from pathlib import Path
import ast, unittest,json,copy
import os, tempfile
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('node_receiver_runtime',Path(__file__).with_name('build_node_receiver_runtime.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
BASE='Class:                             ELF64\nMachine:                           Advanced Micro Devices X86-64\n(NEEDED) Shared library: [libc.so.6]\n'
class Tests(unittest.TestCase):
 def test_exact_local_node_runpath_is_explicitly_recorded(self):self.assertEqual(m.parse_metadata(BASE+'(RUNPATH) Library runpath: [$ORIGIN/../lib:$ORIGIN/]\n',node=True)['runpath'],[m.NODE_RUNPATH])
 def test_library_without_runpath_is_supported(self):self.assertEqual(m.parse_metadata(BASE)['needed'],['libc.so.6'])
 def test_rpath_is_never_accepted(self):
  for node in (False,True):
   with self.subTest(node=node),self.assertRaises(ValueError):m.parse_metadata(BASE+'(RPATH) Library rpath: [/tmp]\n',node=node)
 def test_other_and_duplicate_runpaths_fail(self):
  for paths in ('/tmp','$ORIGIN','/home/user/lib','$ORIGIN/../lib:$ORIGIN/]\n(RUNPATH) Duplicate: [$ORIGIN/../lib:$ORIGIN/'):
   with self.subTest(paths=paths),self.assertRaises(ValueError):m.parse_metadata(BASE+'(RUNPATH) Library runpath: ['+paths+']\n',node=True)
 def test_node_profile_cannot_be_reused_for_libraries(self):
  with self.assertRaises(ValueError):m.parse_metadata(BASE+'(RUNPATH) Library runpath: [$ORIGIN/../lib:$ORIGIN/]\n')
 def test_unreviewed_interpreter_fails(self):
  with self.assertRaises(ValueError):m.parse_metadata(BASE+'[Requesting program interpreter: /tmp/loader]\n',node=True)
 def test_library_path_injection_and_ambiguous_soname_fail(self):
  for extra in ('(NEEDED) Shared library: [../../private]\n','(SONAME) Name: [one.so]\n(SONAME) Name: [two.so]\n'):
   with self.subTest(extra=extra),self.assertRaises(ValueError):m.parse_metadata(BASE+extra)
  for path in ('/home/user/key','/run/secrets/index','/usr/lib/../../home/key'):
   with self.subTest(path=path),self.assertRaises(ValueError):m.public_library_path(Path(path))
 def test_wrong_platform_fails(self):
  for text in (BASE.replace('ELF64','ELF32'),BASE.replace('Advanced Micro Devices X86-64','AArch64')):
   with self.subTest(text=text),self.assertRaises(ValueError):m.parse_metadata(text)
 def component(self):
  # Public schema fixture only; no old source hash is promoted to current evidence.
  value=json.loads((Path(__file__).resolve().parents[2]/'artifacts/model-channel-package-20261102/linux-a/manifest.json').read_text())
  value['builtins']=sorted([*value['builtins'],'node:perf_hooks'])
  for name in ('trading-reply-envelope.mjs','trading-result-policy.mjs','trading-public-errors.mjs','exchange-connection-routes.mjs','agent-trade-performance.mjs'):
   path='components/account-authentication-host/wwwroot/'+name
   value['sources'][path]='0'*64;value['files'][path]={'sha256':'0'*64,'size':0}
  for name in ('I_Mortal-bounded-response.mjs','I_Mortal-model-tool-definitions.mjs','model-tool-history.mjs','private-store-parent-preflight.mjs','private-store-ancestor-policy.mjs'):
   path='components/local-trading-agent/src/'+name
   value['sources'][path]='0'*64;value['files'][path]={'sha256':'0'*64,'size':0}
  for path in self.historical_only_sources():
   value['sources'].pop(path);value['files'].pop(path)
  return value
 def historical_only_sources(self):
  return ['components/account-authentication-host/wwwroot/exchange-catalog.json',
          *('components/local-trading-agent/src/'+name for name in
            ('bankr-conversation.mjs','model-content-inspection.mjs','model-tool-results.mjs'))]
 def test_channel_component_exact_profile(self):self.assertTrue(m.validate_component_profile(self.component()))
 def test_component_file_records_require_exact_fields_and_bounded_values(self):
  digest = '0' * 64
  cases = [digest, {'sha256': digest}, {'sha256': digest, 'size': 0, 'mode': 0},
           {'sha256': [digest], 'size': 0}, {'sha256': 'G' * 64, 'size': 0}]
  cases += [{'sha256': digest, 'size': size}
            for size in (False, 1.0, -1, 8 * 1024 * 1024 + 1)]
  for item in cases:
   value = self.component()
   value['files']['service.mjs'] = item
   with self.subTest(item=item), self.assertRaisesRegex(ValueError,'SAFE_COMPONENT_INVENTORY_REQUIRED'):
    m.validate_component_profile(value)
 def test_staging_rejects_wrong_size_even_with_matching_digest(self):
  # Run the actual staging checks without invoking the gated builder or writing files.
  parsed = ast.parse(Path(m.__file__).read_text(encoding='utf-8'))
  loop = next(node for node in ast.walk(parsed) if isinstance(node, ast.For)
              and ast.unparse(node.iter) == 'sorted(entries.items())')
  checks = compile(ast.Module(body=loop.body[:4], type_ignores=[]), '<staging checks>', 'exec')
  data = b'public fixture'
  for size, pin, error in (
      (len(data), m.elf.sha(data), None),
      (len(data) + 1, m.elf.sha(data), 'COMPONENT_FILE_SIZE_MISMATCH'),
      (len(data), '0' * 64, 'NODE_RUNTIME_INPUT_CHANGED'),
  ):
   with self.subTest(size=size, error=error):
    scope = {'elf': type('Fixture', (), {'read': staticmethod(lambda _: data),
                                        'sha': staticmethod(m.elf.sha)}),
             'source': None, 'name': 'opt/imortal-receiver/service.mjs', 'pin': pin,
             'm': {'files': {'service.mjs': {'size': size}}}}
    if error is None:
     exec(checks, scope)
    else:
     with self.assertRaisesRegex(ValueError, error):
      exec(checks, scope)
 def test_manifest_decoding_preserves_valid_profile(self):
  self.assertTrue(m.validate_component_profile(m.decode_manifest(json.dumps(self.component()).encode('utf-8'))))
 def test_manifest_byte_limit_is_inclusive(self):
  raw = b'{}' + b' ' * (m.MANIFEST_MAX_BYTES - 2)
  self.assertEqual(m.decode_manifest(raw), {})
  with self.assertRaisesRegex(ValueError, 'COMPONENT_MANIFEST_TOO_LARGE'):
   m.decode_manifest(raw + b' ')
 @unittest.skipUnless(hasattr(os, 'O_NOFOLLOW'), 'requires POSIX snapshot flags')
 def test_oversized_manifest_denied_before_stream_read(self):
  with tempfile.TemporaryDirectory() as folder:
   path = Path(folder).resolve() / 'manifest.json'
   with path.open('wb') as stream:
    stream.truncate(m.MANIFEST_MAX_BYTES + 1)
   with patch.object(m.elf.os, 'fdopen', side_effect=AssertionError('unexpected stream read')):
    with self.assertRaisesRegex(ValueError, 'BOUNDED_REGULAR_FILE_REQUIRED'):
     m.elf.read(path, max_bytes=m.MANIFEST_MAX_BYTES)
 def test_manifest_decoding_rejects_duplicate_fields(self):
  for raw in (br'{"production_ready":true,"production_ready":false}',
              br'{"tools":{"\u0061corn":"synthetic","acorn":"8.15.0"}}',
              br'{"files":{"service.mjs":{"size":1,"size":2}}}'):
   with self.subTest(raw=raw), self.assertRaisesRegex(ValueError,'DUPLICATE_MANIFEST_FIELD'):
    m.decode_manifest(raw)
 def test_manifest_decoding_rejects_non_utf8_and_non_json_constants(self):
  for raw in (b'{"entry":"\xff"}', '{}'.encode('utf-16'), b'{"size":NaN}', b'{"size":Infinity}'):
   with self.subTest(raw=raw), self.assertRaises(ValueError):
    m.decode_manifest(raw)
 def test_channel_downgrade_and_extra_builtin_fail(self):
  for key,value in [('protocol','imortal-model-receiver-component-v1'),('builtins',['node:child_process']),('exports',[])]:
   v=self.component();v[key]=value
   with self.subTest(key=key),self.assertRaises(ValueError):m.validate_component_profile(v)
 def test_false_production_and_closure_claims_fail(self):
  for key in ['production_ready','release_approved','all_five_platforms_accepted']:
   v=self.component();v[key]=True
   with self.subTest(key=key),self.assertRaises(ValueError):m.validate_component_profile(v)
  v=self.component();v['files']['extra.env']={'sha256':'0'*64,'size':0}
  with self.assertRaises(ValueError):m.validate_component_profile(v)
 def test_original_v1_profile_still_accepted(self):
  v=json.loads((Path(__file__).resolve().parents[2]/'artifacts/model-receiver-component-20261101/linux-b/manifest.json').read_text());self.assertFalse(m.validate_component_profile(v,require_current=False))
 def test_legacy_profile_denied_by_default_and_explicit_only(self):
  value=self.component();value['builtins'].remove('node:perf_hooks')
  with self.assertRaises(ValueError):m.validate_component_profile(value)
  for name in ('trading-reply-envelope.mjs','trading-result-policy.mjs','trading-public-errors.mjs','exchange-connection-routes.mjs','agent-trade-performance.mjs'):
   path='components/account-authentication-host/wwwroot/'+name
   value['sources'].pop(path);value['files'].pop(path)
  for name in ('I_Mortal-bounded-response.mjs','I_Mortal-model-tool-definitions.mjs','model-tool-history.mjs','private-store-parent-preflight.mjs','private-store-ancestor-policy.mjs'):
   path='components/local-trading-agent/src/'+name
   value['sources'].pop(path);value['files'].pop(path)
  for path in self.historical_only_sources():
   value['sources'][path]='0'*64;value['files'][path]={'sha256':'0'*64,'size':0}
  self.assertTrue(m.validate_component_profile(value,require_current=False))
 def test_each_reply_validation_dependency_is_mandatory(self):
  for name in ('trading-reply-envelope.mjs','trading-result-policy.mjs','trading-public-errors.mjs','exchange-connection-routes.mjs','agent-trade-performance.mjs'):
   value=self.component();path='components/account-authentication-host/wwwroot/'+name
   value['sources'].pop(path);value['files'].pop(path)
   with self.subTest(name=name),self.assertRaisesRegex(ValueError,'EXACT_COMPONENT_CLOSURE_REQUIRED'):
    m.validate_component_profile(value)
 def test_current_profile_mode_requires_real_boolean(self):
  for value in (0,1,None,'true'):
   with self.subTest(value=value),self.assertRaises(ValueError):m.validate_component_profile(self.component(),require_current=value)
 def test_each_identity_and_history_dependency_is_mandatory(self):
  for name in ('I_Mortal-bounded-response.mjs','I_Mortal-model-tool-definitions.mjs','model-tool-history.mjs','private-store-parent-preflight.mjs','private-store-ancestor-policy.mjs'):
   value=self.component();path='components/local-trading-agent/src/'+name
   value['sources'].pop(path);value['files'].pop(path)
   with self.subTest(name=name),self.assertRaisesRegex(ValueError,'EXACT_COMPONENT_CLOSURE_REQUIRED'):
    m.validate_component_profile(value)
if __name__=='__main__':unittest.main()
