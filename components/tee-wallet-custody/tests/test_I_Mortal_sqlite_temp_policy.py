"""I_Mortal five-platform source parity; not native temporary-file acceptance."""
import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
class Tests(unittest.TestCase):
    def test_all_five_reference_policies_require_memory_temporaries(self):
        paths={'windows':'components/native-session-storage/NativeSqliteConnectionPolicy.cs',
            'linux':'components/native-session-storage/NativeSqliteConnectionPolicy.cs',
            'ios':'components/apple/Sources/IMortalBiometricLogin/NativeSqliteConnectionPolicy.swift',
            'macos':'components/apple/Sources/IMortalBiometricLogin/NativeSqliteConnectionPolicy.swift',
            'android':'components/android/src/main/kotlin/com/imortal/auth/NativeSqliteConnectionPolicy.kt'}
        for platform,path in paths.items():
            with self.subTest(platform=platform):
                source=(ROOT/path).read_text()
                self.assertIn("sqlite_compileoption_used('TEMP_STORE=0')",source)
                self.assertIn('"temp_store"',source)
                self.assertIn('RequireInteger' if platform in ('windows','linux') else 'requireInteger',source)
                self.assertIn('"temp_store" to 2' if platform=='android' else '("temp_store", 2)',source)
if __name__=='__main__':unittest.main()
