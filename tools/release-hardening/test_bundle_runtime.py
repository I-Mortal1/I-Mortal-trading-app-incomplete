import importlib.util
from pathlib import Path
import os
import stat
import tempfile
import unittest

spec=importlib.util.spec_from_file_location('bundle_runtime',Path(__file__).with_name('bundle_runtime.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve();self.source=self.root/'source';self.source.write_bytes(b'public fixture data')
        self.pin=m.elf.sha(self.source.read_bytes());self.output=self.root/'staged'
    def test_readonly_data_and_elf_modes(self):
        elf=self.root/'elf';elf.write_bytes(b'\x7fELFsynthetic fixture, never executed');elf.chmod(0o777)
        rows=m.stage({'etc/config':(self.source,self.pin),'bin/runtime':(elf,m.elf.sha(elf.read_bytes()))},self.output)
        self.assertEqual(rows['etc/config']['mode'],0o444);self.assertEqual(rows['bin/runtime']['mode'],0o555)
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode),0o555)
        self.assertEqual(elf.read_bytes(),b'\x7fELFsynthetic fixture, never executed')
        m.tree(self.output,rows)
    def test_path_escape_denied_before_staging(self):
        for name in ('../escape','/absolute','etc/../escape','etc\\escape'):
            with self.subTest(name=name),self.assertRaises(ValueError):m.stage({name:(self.source,self.pin)},self.output)
        self.assertFalse(self.output.exists())
    def test_bad_source_pin_denied_before_staging(self):
        with self.assertRaisesRegex(ValueError,'RUNTIME_INPUT_PIN_MISMATCH'):
            m.stage({'etc/config':(self.source,'0'*64)},self.output)
        self.assertFalse(self.output.exists())
    def test_extra_file_and_empty_directory_rejected(self):
        rows=m.stage({'config':(self.source,self.pin)},self.output);self.output.chmod(0o755)
        extra=self.output/'extra';extra.write_bytes(b'extra')
        with self.assertRaisesRegex(ValueError,'EXACT_RUNTIME_FILE_SET_REQUIRED'):m.tree(self.output,rows)
        extra.unlink();extra.mkdir();self.output.chmod(0o555)
        with self.assertRaisesRegex(ValueError,'EXACT_RUNTIME_DIRECTORY_SET_REQUIRED'):m.tree(self.output,rows)
    def test_write_bit_in_readback_denied(self):
        rows=m.stage({'config':(self.source,self.pin)},self.output)
        (self.output/'config').chmod(0o644)
        with self.assertRaisesRegex(ValueError,'RUNTIME_READBACK_MISMATCH'):m.tree(self.output,rows)
    def test_source_link_denied(self):
        link=self.root/'link';link.symlink_to(self.source)
        with self.assertRaises(ValueError):m.stage({'config':(link,self.pin)},self.output)
        self.assertFalse(self.output.exists())
    def test_existing_stage_not_overwritten(self):
        self.output.mkdir();(self.output/'sentinel').write_bytes(b'preserve')
        with self.assertRaises(FileExistsError):m.stage({'config':(self.source,self.pin)},self.output)
        self.assertEqual((self.output/'sentinel').read_bytes(),b'preserve')

if __name__=='__main__':unittest.main()
