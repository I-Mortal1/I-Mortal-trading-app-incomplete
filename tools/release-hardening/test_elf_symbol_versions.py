"""I_Mortal public symbol-version parser fixtures; no ELF execution."""
import importlib.util,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('versions',Path(__file__).with_name('elf_symbol_versions.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
TEXT="Version needs section '.gnu.version_r' contains 1 entry:\n  000: Version: 1 File: libc.so.6 Cnt: 1\n  001: Name: GLIBC_2.34 Flags: none Version: 2\n"
class Tests(unittest.TestCase):
    def test_exact_requirement(self):self.assertEqual(m.parse(TEXT)['needs'],{'libc.so.6':['GLIBC_2.34']})
    def test_missing_or_downgraded_namespace_denies(self):
        for providers in ({},{'libc.so.6':dict(definitions=['GLIBC_2.2.5'])}):
            self.assertTrue(m.missing_versions(m.parse(TEXT),providers))
    def test_exact_namespace_match(self):self.assertFalse(m.missing_versions(m.parse(TEXT),{'libc.so.6':dict(definitions=['GLIBC_2.34'])}))
    def test_truncated_count_denies(self):
        with self.assertRaises(ValueError):m.parse(TEXT.replace('Cnt: 1','Cnt: 2'))
    def test_unknown_flags_deny(self):
        with self.assertRaises(ValueError):m.parse(TEXT.replace('Flags: none','Flags: unknown'))
    def test_malformed_library_denies(self):
        with self.assertRaises(ValueError):m.parse(TEXT.replace('libc.so.6','../private'))
    def test_definitions_are_separate(self):
        text="Version definition section '.gnu.version_d' contains 1 entry:\n  000: Rev: 1 Flags: none Index: 2 Cnt: 1 Name: GLIBC_2.34\n"
        self.assertEqual(m.parse(text)['definitions'],['GLIBC_2.34'])
if __name__=='__main__':unittest.main()
