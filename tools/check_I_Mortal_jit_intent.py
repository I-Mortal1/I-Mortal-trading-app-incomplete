"""I_Mortal isolated public-intent tests; no credential or signing providers."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'components/tee-wallet-custody'))
suite = unittest.defaultTestLoader.discover(
    str(ROOT/'components/tee-wallet-custody/tests'),
    pattern='test_I_Mortal_treasury_jit_*.py')
result = unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(0 if result.wasSuccessful() else 1)
