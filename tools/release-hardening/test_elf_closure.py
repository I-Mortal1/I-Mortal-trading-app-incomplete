import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('elf_closure',Path(__file__).with_name('elf_closure.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
        self.runtime=self.root/'runtime';self.runtime.mkdir()
        self.components=self.root/'components';self.components.mkdir()
        self.sdk=self.root/'sdk';self.sdk.mkdir()
        self.output=self.root/'output'
        self.seed=self.runtime/'python';self.seed.write_bytes(b'\x7fELFsynthetic-not-executable')
        self.empty=self.components/'empty';self.empty.write_bytes(b'')
        self.rpin=self.root/'runtime.json';self.cpin=self.root/'components.json'
        self.pins()
    def pins(self):
        for folder,pin in ((self.runtime,self.rpin),(self.components,self.cpin)):
            pin.write_text(json.dumps({'files':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in folder.iterdir() if p.is_file()}}))
    def build(self,needed=('libfixture.so',)):
        def meta(p):return dict(needed=list(needed) if p==self.seed else [],soname=None,interpreter=None)
        with patch.object(m,'metadata',side_effect=meta):
            return m.build(runtime=self.runtime,runtime_inventory=self.rpin,components=self.components,
                component_manifest=self.cpin,sdk=self.sdk,output=self.output)
    def library(self):
        p=self.sdk/'usr/lib/x86_64-linux-gnu/libfixture.so';p.parent.mkdir(parents=True);p.write_bytes(b'\x7fELFpublic-library')
        return p
    def test_only_sdk_library_copied_and_no_authorization(self):
        source=self.library();result=self.build()
        self.assertEqual((self.output/'lib/libfixture.so').read_bytes(),source.read_bytes())
        self.assertTrue(result['static_needed_graph_resolved'])
        for k in ('implicit_host_fallback','input_binaries_executed','complete_runtime_accepted','production_ready','live_signing_enabled'):
            self.assertIs(result[k],False)
    def test_missing_sdk_library_does_not_fall_back_to_host(self):
        with self.assertRaisesRegex(ValueError,'SDK_LIBRARY_MISSING'):self.build(('libc.so.6',))
        self.assertFalse(self.output.exists())
    def test_absolute_sdk_symlink_stays_inside_sdk(self):
        source=self.library();(self.sdk/'lib').symlink_to('/usr/lib',target_is_directory=True)
        self.assertEqual(m.sdk_file(self.sdk,'/lib/x86_64-linux-gnu/libfixture.so'),source)
    def test_sdk_symlink_escape_denied(self):
        (self.sdk/'escape').symlink_to('../../outside')
        with self.assertRaisesRegex(ValueError,'SDK_ESCAPE'):m.sdk_file(self.sdk,'/escape')
    def test_sdk_symlink_cycle_denied(self):
        (self.sdk/'cycle').symlink_to('cycle')
        with self.assertRaisesRegex(ValueError,'SDK_LINK_CYCLE'):m.sdk_file(self.sdk,'/cycle')
    def test_needed_path_injection_denied(self):
        for name in ('../lib.so','/lib/libc.so.6','bad\n.so','.', '..'):
            with self.subTest(name=name),self.assertRaises(ValueError):m.library_name(name)
    def test_extra_unlisted_input_denied(self):
        (self.runtime/'unexpected').write_bytes(b'not in inventory')
        with self.assertRaisesRegex(ValueError,'EXACT_INPUT_FILES_REQUIRED'):self.build()
    def test_changed_input_denied_before_output(self):
        self.seed.write_bytes(b'\x7fELFchanged')
        with self.assertRaisesRegex(ValueError,'INPUT_HASH_MISMATCH'):self.build()
        self.assertFalse(self.output.exists())
    def test_ambiguous_sdk_library_denied(self):
        self.library();p=self.sdk/'lib/x86_64-linux-gnu/libfixture.so';p.parent.mkdir(parents=True);p.write_bytes(b'\x7fELFdifferent')
        with self.assertRaisesRegex(ValueError,'SDK_LIBRARY_AMBIGUOUS'):self.build()
    def test_missing_transitive_library_denies_before_output(self):
        self.library()
        def meta(p):
            return dict(needed=['libfixture.so'] if p==self.seed else ['libmissing.so'],soname=None,interpreter=None)
        with patch.object(m,'metadata',side_effect=meta),self.assertRaisesRegex(ValueError,'SDK_LIBRARY_MISSING:libmissing.so'):
            m.build(runtime=self.runtime,runtime_inventory=self.rpin,components=self.components,
                component_manifest=self.cpin,sdk=self.sdk,output=self.output)
        self.assertFalse(self.output.exists())
    def test_sdk_drift_during_resolution_denied_before_output(self):
        library=self.library()
        def meta(p):
            if p==library:library.write_bytes(b'\x7fELFchanged-during-review')
            return dict(needed=['libfixture.so'] if p==self.seed else [],soname=None,interpreter=None)
        with patch.object(m,'metadata',side_effect=meta),self.assertRaisesRegex(ValueError,'INPUT_CHANGED'):
            m.build(runtime=self.runtime,runtime_inventory=self.rpin,components=self.components,
                component_manifest=self.cpin,sdk=self.sdk,output=self.output)
        self.assertFalse(self.output.exists())
    def test_metadata_uses_readelf_without_executing_candidate(self):
        row=type('Result',(),{'returncode':0,'stdout':b'Class:                             ELF64\nAdvanced Micro Devices X86-64\n'})()
        with patch.object(m.subprocess,'run',return_value=row) as run:
            m.metadata(self.seed)
        self.assertEqual(run.call_args.args[0],['/usr/bin/readelf','-h','-l','-d',str(self.seed)])
    def test_loader_search_paths_require_review(self):
        row=type('Result',(),{'returncode':0,'stdout':b'Class:                             ELF64\nAdvanced Micro Devices X86-64\n(RUNPATH) [/untrusted]'})()
        with patch.object(m.subprocess,'run',return_value=row),self.assertRaisesRegex(ValueError,'ELF_SEARCH_PATH_REVIEW_REQUIRED'):
            m.metadata(self.seed)
    def test_existing_destination_never_overwritten(self):
        self.output.mkdir();(self.output/'sentinel').write_bytes(b'preserve')
        with self.assertRaisesRegex(ValueError,'FRESH_OUTPUT_REQUIRED'):self.build()
        self.assertEqual((self.output/'sentinel').read_bytes(),b'preserve')

if __name__=='__main__':unittest.main()
