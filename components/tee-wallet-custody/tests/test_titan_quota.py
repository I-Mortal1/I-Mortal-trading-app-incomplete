"""Real journal; synthetic CAS witness and root callback, not production trust."""
import tempfile,unittest
from pathlib import Path
from imortal_custody.common import CustodyDenied
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.titan_quota import ProtectedTitanSendQuota
class Anchor:
 def __init__(self):self.head={'sequence':0,'head':GENESIS};self.reject=False
 def read(self,stream):return dict(self.head)
 def compare_and_swap(self,stream,old,new):
  if self.reject or self.head!=old:return False
  self.head=dict(new);return True
class Tests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.path=Path(self.tmp.name)/'quota';self.anchor=Anchor();self.now=100000
  self.journal=AuthorizationJournal(self.path,stream='1'*64,anchor=self.anchor,bootstrap=True);self.addCleanup(lambda:self.journal.close());self.quota=self.make();self.allowed=True
 def make(self,budget=2):return ProtectedTitanSendQuota(journal=self.journal,credential_ref='2'*64,daily_application_budget=budget,clock=lambda:self.now)
 def reserve(self,n,**changes):
  args=dict(credential_ref='2'*64,challenge_id=format(n,'032x'),now=self.now,authorize=lambda:self.allowed);args.update(changes);return self.quota.reserve(**args)
 def denied(self,n,**kw):
  with self.assertRaises(CustodyDenied):self.reserve(n,**kw)
 def test_rolling_daily_limit(self):
  self.assertTrue(self.reserve(1));self.assertTrue(self.reserve(2));self.denied(3);self.now+=86400;self.assertTrue(self.reserve(3))
 def test_challenge_never_reusable(self):self.reserve(1);self.now+=86401;self.denied(1)
 def test_restart_preserves(self):
  self.reserve(1);self.journal.close();self.journal=AuthorizationJournal(self.path,stream='1'*64,anchor=self.anchor);self.quota=self.make();self.denied(1);self.reserve(2);self.denied(3)
 def test_wrong_credential(self):self.denied(1,credential_ref='3'*64)
 def test_bad_nonce(self):self.denied(1,challenge_id='invalid')
 def test_revocation(self):self.allowed=False;self.denied(1)
 def test_clock_rollback(self):self.reserve(1);self.now-=1;self.denied(2)
 def test_policy_change_no_reset(self):self.reserve(1);self.quota=self.make(3);self.denied(2)
 def test_uncertain_anchor(self):
  self.anchor.reject=True;self.denied(1);self.anchor.reject=False;self.denied(1);self.denied(2)
 def test_local_rollback(self):self.reserve(1);self.journal.db.execute('DELETE FROM events');self.denied(1)
 def test_profile_rebinding(self):self.quota.budget=500;self.denied(1)
 def test_no_private_mail_data(self):
  self.reserve(1);payload=self.journal.db.execute('SELECT payload FROM events').fetchone()[0]
  for word in ('recipient','password','mailbox','code','@'):self.assertNotIn(word,payload)
 def test_no_default_or_bypass(self):
  for n in (0,501,True,None):
   with self.assertRaises(CustodyDenied):self.make(n)
 def test_two_instances_share_one_budget(self):
  other=AuthorizationJournal(self.path,stream='1'*64,anchor=self.anchor)
  try:
   quota=ProtectedTitanSendQuota(journal=other,credential_ref='2'*64,daily_application_budget=2,clock=lambda:self.now)
   self.reserve(1);self.assertTrue(quota.reserve(credential_ref='2'*64,challenge_id=format(2,'032x'),now=self.now,authorize=lambda:True));self.denied(3)
  finally:other.close()
 def test_revocation_after_commit_still_spends_reservation(self):
  calls=[0]
  def authorize():calls[0]+=1;return calls[0]<4
  self.denied(1,authorize=authorize);self.denied(1);self.reserve(2);self.denied(3)
if __name__=='__main__':unittest.main()
