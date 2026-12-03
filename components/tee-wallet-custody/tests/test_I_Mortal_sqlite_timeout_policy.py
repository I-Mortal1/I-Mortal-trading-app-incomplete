"""I_Mortal public in-memory SQLite/reference source checks, not native acceptance."""
import sqlite3,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
class Tests(unittest.TestCase):
    def test_public_sqlite_effective_timeout_values(self):
        db=sqlite3.connect(':memory:')
        try:
            for value in (1000,5000):
                self.assertEqual(db.execute('PRAGMA busy_timeout='+str(value)).fetchall(),[(value,)])
                self.assertEqual(db.execute('PRAGMA busy_timeout').fetchall(),[(value,)])
        finally:db.close()
    def test_all_five_native_reference_policies_check_effective_value(self):
        desktop=(ROOT/'components/native-session-storage/NativeSqliteConnectionPolicy.cs').read_text()
        apple=(ROOT/'components/apple/Sources/IMortalBiometricLogin/NativeSqliteConnectionPolicy.swift').read_text()
        android=(ROOT/'components/android/src/main/kotlin/com/imortal/auth/NativeSqliteConnectionPolicy.kt').read_text()
        for platform in ('windows','linux'):
            with self.subTest(platform=platform):
                self.assertIn('("busy_timeout", 1000)',desktop)
                self.assertIn('RequireInteger(connection, $"PRAGMA {name}", value)',desktop)
        for platform in ('ios','macos'):
            with self.subTest(platform=platform):
                self.assertIn('sqlite3_busy_timeout(db, 1000) == SQLITE_OK',apple)
                self.assertIn('requireInteger(db, "PRAGMA busy_timeout", 1000)',apple)
        self.assertIn('requireInteger(db, "PRAGMA busy_timeout=1000", 1000)',android)
        self.assertIn('requireInteger(db, "PRAGMA busy_timeout", 1000)',android)
        store=(ROOT/'components/apple/Sources/IMortalBiometricLogin/DurableNativeSessionStore.swift').read_text()
        self.assertNotIn('sqlite3_busy_timeout(',store)
if __name__=='__main__':unittest.main()
