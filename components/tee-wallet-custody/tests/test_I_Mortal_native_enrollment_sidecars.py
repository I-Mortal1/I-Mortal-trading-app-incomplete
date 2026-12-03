"""I_Mortal native source-order regression checks; NOT compilation/device proof."""
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[3]
class Tests(unittest.TestCase):
    def read(self,path):return (ROOT/path).read_text()
    def test_windows_linux_check_before_create(self):
        source=self.read('components/native-session-storage/DurableNativeSessionStore.cs')
        create=source.split('public static DurableNativeSessionStore CreateForAuthorizedEnrollment(',1)[1].split('public static DurableNativeSessionStore OpenExisting(',1)[0]
        self.assertLess(create.index('RequireNoEnrollmentSidecars(store.path)'),create.index('new FileStream(store.path, options)'))
        self.assertIn('FileMode.CreateNew',create)
    def test_desktop_reuses_fail_closed_metadata_query(self):
        source=self.read('components/native-session-storage/PrivateNativeStoragePath.cs')
        helper=source.split('internal static void RequireNoEnrollmentSidecars(',1)[1].split('private static bool OptionalFilePresent(',1)[0]
        self.assertIn('if (OptionalFilePresent(path + suffix))',helper)
        self.assertIn('throw new CryptographicException(',helper)
        for suffix in ('-journal','-wal','-shm'):self.assertIn('"'+suffix+'"',helper)
        self.assertNotIn('Delete(',helper)
    def test_android_check_before_create(self):
        source=self.read('components/android/src/main/kotlin/com/imortal/auth/DurableNativeSessionStore.kt')
        create=source.split('fun createForAuthorizedEnrollment(',1)[1].split('fun openExisting(',1)[0]
        self.assertLess(create.index('store.requireNoEnrollmentSidecars()'),create.index('val descriptor=Os.open('))
        self.assertIn('Os.mkdir(dir.path,448)',create)
    def test_android_only_explicit_missing_can_continue(self):
        source=self.read('components/android/src/main/kotlin/com/imortal/auth/DurableNativeSessionStore.kt')
        helper=source.split('private fun requireNoEnrollmentSidecars()',1)[1].split('private fun checkPath()',1)[0]
        self.assertIn('Os.lstat(file.path+suffix)',helper)
        self.assertIn('if(failure.errno==OsConstants.ENOENT) { checkDirectoryMetadata();continue } else throw failure',helper)
        self.assertIn('error("Existing enrollment sidecar;',helper)
        self.assertNotIn('.delete(',helper)
    def test_ios_macos_check_before_exclusive_open(self):
        source=self.read('components/apple/Sources/IMortalBiometricLogin/DurableNativeSessionStore.swift')
        create=source.split('/// Creates a fresh directory and database only.',1)[1].split('public static func openExisting(',1)[0]
        self.assertLess(create.index('store.requireNoEnrollmentSidecars()'),create.index('let fd = open('))
        self.assertIn('O_EXCL | O_NOFOLLOW',create)
    def test_apple_only_explicit_missing_can_continue(self):
        source=self.read('components/apple/Sources/IMortalBiometricLogin/DurableNativeSessionStore.swift')
        helper=source.split('private func requireNoEnrollmentSidecars()',1)[1].split('private func exec(',1)[0]
        self.assertIn('guard result != 0, errno == ENOENT else { throw Failure.unavailable }',helper)
        self.assertIn('try validateDirectoryMetadata()',helper)
        self.assertNotIn('removeItem',helper)
    def test_android_creates_private_file_without_path_chmod(self):
        source=self.read('components/android/src/main/kotlin/com/imortal/auth/DurableNativeSessionStore.kt')
        create=source.split('fun createForAuthorizedEnrollment(',1)[1].split('fun openExisting(',1)[0]
        self.assertNotIn('createNewFile()',create)
        self.assertNotIn('Os.chmod(',create)
        self.assertIn('OsConstants.O_WRONLY or OsConstants.O_CREAT or OsConstants.O_EXCL or OsConstants.O_NOFOLLOW,384',create)
        self.assertIn('try { Os.fsync(descriptor) } finally { Os.close(descriptor) }',create)
        self.assertLess(create.index('store.requireNoEnrollmentSidecars()'),create.index('profile.check()',create.index('store.requireNoEnrollmentSidecars()')))
    def test_all_native_sqlite_opens_require_existing_file(self):
        android=self.read('components/android/src/main/kotlin/com/imortal/auth/DurableNativeSessionStore.kt')
        apple=self.read('components/apple/Sources/IMortalBiometricLogin/DurableNativeSessionStore.swift')
        desktop=self.read('components/native-session-storage/DurableNativeSessionStore.cs')
        self.assertNotIn('CREATE_IF_NECESSARY',android)
        self.assertIn('SQLiteDatabase.OPEN_READWRITE or SQLiteDatabase.NO_LOCALIZED_COLLATORS',android)
        self.assertNotIn('SQLITE_OPEN_CREATE',apple)
        self.assertIn('SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX',apple)
        self.assertNotIn('SqliteOpenMode.ReadWriteCreate',desktop)
        self.assertIn('Mode = SqliteOpenMode.ReadWrite',desktop)
    def test_other_native_creation_preserves_exclusivity(self):
        apple=self.read('components/apple/Sources/IMortalBiometricLogin/DurableNativeSessionStore.swift')
        desktop=self.read('components/native-session-storage/DurableNativeSessionStore.cs')
        self.assertIn('O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600',apple)
        self.assertIn('mkdir(directory.path, 0o700)',apple)
        self.assertIn('Mode = FileMode.CreateNew',desktop)
        self.assertIn('options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite',desktop)
if __name__=='__main__':unittest.main()
