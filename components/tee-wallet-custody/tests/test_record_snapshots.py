"""Synthetic encrypted records; authority fixture is not a production root."""
import tempfile
import unittest
import uuid
from pathlib import Path
from imortal_custody.common import CustodyDenied
from imortal_custody.record_snapshots import VerifiedRecordSnapshots
from imortal_custody.anchored_records import AnchoredPrivateRecordRepository
from imortal_custody.checkpoint import CheckpointStore
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.private_records import RecordScope,PrivateRecordCodec
from imortal_custody.record_cipher import AttestedRecordCipher
class SnapshotTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
  self.anchor=CheckpointStore(self.root/'anchor',create=True,development_mode=True);self.anchor.enroll('a'*64,{'sequence':0,'head':GENESIS})
  self.journal=AuthorizationJournal(self.root/'source',stream='a'*64,anchor=self.anchor,bootstrap=True)
  class Authorizer:
   def authorize(*_):return True
  class Release:
   def release_record_dek(*_,**kw):return b'k'*32
  self.codec=PrivateRecordCodec(authorizer=Authorizer(),cipher=AttestedRecordCipher(release_authority=Release()))
  self.repo=AnchoredPrivateRecordRepository(journal=self.journal,codec=self.codec)
  self.scope=RecordScope(*(str(uuid.uuid4())for _ in range(3)),1,'connection');self.repo.save(self.scope,{'private':'SYNTHETIC SECRET'},previous_revision=0)
  class Authority:
   def consume(_,challenge,receipt,**kw):
    if receipt!='FIXTURE':raise CustodyDenied('TEST_DENIED')
    return {'request_id':'b'*64}
   def revalidate(*_):return True
   def finish(*_,**kw):pass
  self.authority=Authority();self.service=VerifiedRecordSnapshots(journal=self.journal,authority=self.authority)
 def tearDown(self):self.journal.close();self.anchor.close();self.tmp.cleanup()
 def create(self,path,action='backup',service=None):
  service=service or self.service
  return service.create(service.describe(destination=path,action=action),path,challenge={'scope':{'operation':'record.'+action}},root_receipt='FIXTURE')
 def test_backup_and_restore_current_ciphertext_only(self):
  result=self.create(self.root/'backup');self.assertFalse(result['wallet_keys_exported'])
  self.assertNotIn(b'SYNTHETIC SECRET',(self.root/'backup').read_bytes())
  backup=AuthorizationJournal(self.root/'backup',stream='a'*64,anchor=self.anchor)
  try:
   service=VerifiedRecordSnapshots(journal=backup,authority=self.authority)
   self.create(self.root/'restored','restore',service)
  finally:backup.close()
  restored=AuthorizationJournal(self.root/'restored',stream='a'*64,anchor=self.anchor)
  try:self.assertEqual(AnchoredPrivateRecordRepository(journal=restored,codec=self.codec).read(self.scope),{'private':'SYNTHETIC SECRET'})
  finally:restored.close()
 def test_existing_destination_never_overwritten(self):
  path=self.root/'occupied';path.write_bytes(b'KEEP')
  with self.assertRaises(CustodyDenied):self.create(path)
  self.assertEqual(path.read_bytes(),b'KEEP')
 def test_missing_or_invalid_root_never_creates_file(self):
  path=self.root/'denied';plan=self.service.describe(destination=path)
  for service,receipt in [(VerifiedRecordSnapshots(journal=self.journal), 'FIXTURE'),(self.service,'INVALID')]:
   with self.assertRaises(CustodyDenied):service.create(plan,path,challenge={'scope':{'operation':'record.backup'}},root_receipt=receipt)
  self.assertFalse(path.exists())
 def test_wrong_operation_and_modified_plan_denied(self):
  plan=self.service.describe(destination=self.root/'denied');plan['head']='d'*64
  with self.assertRaises(CustodyDenied):self.service.create(plan,self.root/'denied',challenge={'scope':{'operation':'record.backup'}},root_receipt='FIXTURE')
  plan=self.service.describe(destination=self.root/'denied')
  with self.assertRaises(CustodyDenied):self.service.create(plan,self.root/'denied',challenge={'scope':{'operation':'wallet.sign'}},root_receipt='FIXTURE')
 def test_old_backup_cannot_reset_independent_authority(self):
  self.create(self.root/'backup')
  next=RecordScope(self.scope.tenant_ref,self.scope.record_ref,self.scope.key_ref,2,'connection');self.repo.save(next,{'private':'new'},previous_revision=1)
  with self.assertRaises(CustodyDenied):AuthorizationJournal(self.root/'backup',stream='a'*64,anchor=self.anchor)
 def test_other_database_pages_or_unencrypted_event_never_exported(self):
  # Unrelated SQLite pages are deliberately excluded from logical construction.
  self.journal.db.execute('CREATE TABLE unrelated(secret TEXT)');self.journal.db.execute("INSERT INTO unrelated VALUES('DO NOT EXPORT RAW SQLITE PAGES')")
  self.create(self.root/'backup');self.assertNotIn(b'DO NOT EXPORT RAW SQLITE PAGES',(self.root/'backup').read_bytes())
  self.journal.issue('d'*64,now=1000)
  with self.assertRaises(CustodyDenied):self.create(self.root/'invalid')
  self.assertFalse((self.root/'invalid').exists())
 def test_authorized_destination_cannot_be_substituted(self):
  plan=self.service.describe(destination=self.root/'approved')
  with self.assertRaises(CustodyDenied):self.service.create(plan,self.root/'other',challenge={'scope':{'operation':'record.backup'}},root_receipt='FIXTURE')
  self.assertFalse((self.root/'other').exists())
 def test_expiry_during_copy_removes_partial_snapshot(self):
  checks=[];finished=[]
  def revalidate(operation):
   checks.append(operation)
   if len(checks)>1:raise CustodyDenied('TEST_EXPIRED')
   return True
  self.authority.revalidate=revalidate;self.authority.finish=lambda *a,**kw:finished.append(kw)
  with self.assertRaises(CustodyDenied):self.create(self.root/'expired')
  self.assertFalse((self.root/'expired').exists());self.assertEqual(finished,[{}])
