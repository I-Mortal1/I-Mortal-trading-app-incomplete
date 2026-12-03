"""I_Mortal command-ledger source checks; no native/restore acceptance."""
from pathlib import Path
import re,unittest

PATH=Path(__file__).resolve().parents[3]/'deployment/registration-core/native-challenges/I_Mortal-market-commands-v1.sql'
class Tests(unittest.TestCase):
    def setUp(self):self.sql=re.sub(r'--[^\n]*','',PATH.read_text())
    def test_replay_identity_does_not_reset_with_account_digest_or_epoch(self):
        self.assertIn('PRIMARY KEY(workload_ref,command_id)',self.sql)
        self.assertIn('ON CONFLICT DO NOTHING',self.sql)
        self.assertIn('RETURN FOUND',self.sql)
    def test_no_reset_eviction_or_expiry_path(self):
        self.assertNotRegex(self.sql.lower(),r'\b(delete|truncate|drop|expires_ms|clock_timestamp)\b')
        self.assertEqual(self.sql.count('CREATE FUNCTION'),1)
    def test_security_definer_owner_checks_repeat_and_public_access_revoked(self):
        self.assertEqual(self.sql.count('r.rolname=current_user'),2)
        self.assertEqual(self.sql.count('m.member=r.oid'),2)
        self.assertIn('SECURITY DEFINER SET search_path=pg_catalog',self.sql)
        self.assertEqual(self.sql.count('FROM PUBLIC'),3)
        self.assertNotRegex(self.sql,r'\bGRANT\b')
    def test_all_fixed_binary_fields_validated_and_zero_command_denied(self):
        for field,size in [('workload',32),('command',16),('digest',32),('account',32),('store_epoch',32)]:
            self.assertIn(f'p_{field} IS NULL OR octet_length(p_{field})<>{size}',self.sql)
        self.assertIn("p_command=decode(repeat('00',16),'hex')",self.sql)
    def test_serialized_bounded_pilot_and_supported_isolation_only(self):
        self.assertIn("current_setting('transaction_isolation')<>'read committed'",self.sql)
        self.assertIn('WHERE singleton FOR UPDATE',self.sql)
        self.assertIn(')>=maximum',self.sql)
        self.assertIn(')>=per_workload',self.sql)
if __name__=='__main__':unittest.main(verbosity=2)
