"""I_Mortal explicit POSIX public-file integration; invoke separately on Linux."""
import os,stat,tempfile,unittest
from pathlib import Path
from imortal_custody.common import CustodyDenied
from imortal_custody.private_sqlite import connect_private
assert os.name=='posix', 'Not a Windows/native-client acceptance fixture'

class Tests(unittest.TestCase):
    def test_orphan_sidecars_deny_before_database_creation(self):
        for suffix in ('-wal','-shm','-journal'):
            for exclusive in (False,True):
                with self.subTest(suffix=suffix,exclusive=exclusive),tempfile.TemporaryDirectory(prefix='I_Mortal-public-sidecar-') as directory:
                    parent=Path(directory);parent.chmod(0o700);database=parent/'public.db'
                    sidecar=Path(str(database)+suffix);sidecar.write_bytes(b'public fixture');sidecar.chmod(0o640)
                    with self.assertRaises(CustodyDenied):connect_private(str(database),create=True,exclusive=exclusive)
                    self.assertFalse(database.exists());self.assertEqual(sidecar.read_bytes(),b'public fixture')
                    self.assertEqual(stat.S_IMODE(sidecar.stat().st_mode),0o640)
    def test_dangling_sidecar_is_not_absence(self):
        with tempfile.TemporaryDirectory(prefix='I_Mortal-public-sidecar-') as directory:
            parent=Path(directory);parent.chmod(0o700);database=parent/'public.db'
            sidecar=Path(str(database)+'-wal');target=parent/'absent-public-target';sidecar.symlink_to(target)
            with self.assertRaises(CustodyDenied):connect_private(str(database),create=True,exclusive=True)
            self.assertFalse(database.exists());self.assertTrue(sidecar.is_symlink());self.assertFalse(target.exists())
    def test_fresh_private_enrollment_and_reopen(self):
        with tempfile.TemporaryDirectory(prefix='I_Mortal-public-sidecar-') as directory:
            parent=Path(directory);parent.chmod(0o700);database=parent/'public.db'
            db=connect_private(str(database),create=True,exclusive=True)
            try:db.execute('create table public_fixture(value integer)');db.execute('insert into public_fixture values(7)')
            finally:db.close()
            db=connect_private(str(database))
            try:self.assertEqual(db.execute('select value from public_fixture').fetchone(),(7,))
            finally:db.close()
if __name__=='__main__':unittest.main()
