"""Local ciphertext repository for offline acceptance and protected staging.

Not SQLCipher authentication storage and not rollback authority: the codec's
independent authorizer must validate the current record revision on each read.
No legacy/user data is automatically imported or deleted.
"""
import threading
from .common import CustodyDenied,canonical,strict_json
from .private_sqlite import connect_private

class CiphertextSqliteRepository:
    def __init__(self,path,*,codec,create=False):
        self.codec=codec;self.db=connect_private(path,create=create);self.lock=threading.RLock()
        if create:self.db.execute('CREATE TABLE records(tenant_ref TEXT NOT NULL,record_ref TEXT NOT NULL,revision INTEGER NOT NULL,envelope BLOB NOT NULL,PRIMARY KEY(tenant_ref,record_ref))')
    def save(self,scope,value,*,previous_revision):
        if type(previous_revision)is not int or previous_revision<0 or scope.revision!=previous_revision+1:raise CustodyDenied('INVALID_RECORD_REVISION')
        e=self.codec.seal(scope,value)
        with self.lock:
            try:
                self.db.execute('BEGIN IMMEDIATE')
                if previous_revision==0:
                    result=self.db.execute('INSERT OR IGNORE INTO records VALUES(?,?,?,?)',(scope.tenant_ref,scope.record_ref,scope.revision,canonical(e)))
                else:
                    result=self.db.execute('UPDATE records SET revision=?,envelope=? WHERE tenant_ref=? AND record_ref=? AND revision=?',(scope.revision,canonical(e),scope.tenant_ref,scope.record_ref,previous_revision))
                if result.rowcount!=1:raise ValueError()
                self.db.execute('COMMIT')
            except Exception:
                if self.db.in_transaction:self.db.execute('ROLLBACK')
                raise CustodyDenied('RECORD_WRITE_UNCERTAIN_DO_NOT_RETRY') from None
        return {'record_ref':scope.record_ref,'revision':scope.revision}
    def read(self,scope):
        self.codec._authorize(scope,'open')
        with self.lock:
            try:
                row=self.db.execute('SELECT envelope FROM records WHERE tenant_ref=? AND record_ref=? AND revision=?',(scope.tenant_ref,scope.record_ref,scope.revision)).fetchone()
                if row is None:raise ValueError()
                envelope=strict_json(row[0])
            except Exception:raise CustodyDenied('RECORD_READ_UNAVAILABLE') from None
        return self.codec.open(scope,envelope)
    def close(self):self.db.close()
