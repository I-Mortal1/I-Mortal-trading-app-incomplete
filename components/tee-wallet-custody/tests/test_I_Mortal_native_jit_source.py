"""I_Mortal native source-only checks; NEVER compile/run the key-owning core."""
from pathlib import Path
import re
import unittest
ROOT=Path(__file__).resolve().parents[3]
class NativeJitSource(unittest.TestCase):
    def source(self,name):return (ROOT/'components/tee-secret-runtime'/name).read_text(encoding='utf-8')
    def test_native_gate_has_no_accepting_configuration(self):
        source=self.source('treasury_jit_gate.h')
        self.assertRegex(source,r'static inline int imortal_treasury_jit_signing_admission\(void\)\s*\{\s*return -1;\s*\}')
        self.assertEqual(source.count('return '),1)
    def test_worker_denies_before_configuration_and_engine_initialization(self):
        source=self.source('worker.c')
        self.assertIn('#include "treasury_jit_gate.h"',source)
        self.assertRegex(source,r'imortal_recovery_current registry_current,void \*recovery_context\) \{\s*if \(imortal_treasury_jit_signing_admission\(\) != 0\) return -1;\s*if\(!configuration\)return -1;')
    def test_core_preserves_output_clear_then_denies_before_key_lookup(self):
        source=self.source('ed25519_core.c')
        self.assertIn('#include "treasury_jit_gate.h"',source)
        self.assertRegex(source,r'unsigned char signature\[64\]\) \{\s*if \(!signature\) return -1;\s*memset\(signature, 0, 64\);\s*if \(imortal_treasury_jit_signing_admission\(\) != 0\) return -1;\s*if \(state != 1')
if __name__=='__main__':unittest.main(verbosity=2)
