"""I_Mortal source checks only; no database execution or role acceptance."""
from pathlib import Path
import re
import unittest

QUERY = Path(__file__).resolve().parents[3] / 'deployment/registration-core/native-challenges/I_Mortal-market-role-inventory-v1.sql'

class Tests(unittest.TestCase):
    def setUp(self):
        self.sql = re.sub(r'--[^\n]*', '', QUERY.read_text()).strip()

    def test_fixed_single_statement_has_no_secret_or_write_source(self):
        self.assertEqual(self.sql.count(';'), 1)
        self.assertTrue(self.sql.endswith(';'))
        self.assertNotIn('$', self.sql)
        self.assertNotRegex(self.sql.lower(), r'\b(insert|update|delete|merge|create|alter|drop|grant|revoke|execute|copy|call|do|set)\b')
        self.assertNotRegex(self.sql.lower(), r'\b(pg_authid|rolpassword|rolconfig|pg_db_role_setting)\b')
        relations = set(re.findall(r'\b(?:FROM|JOIN)\s+([a-z_.]+)', self.sql))
        self.assertEqual(relations, {'seeds', 'reachable', 'pg_catalog.pg_roles', 'pg_catalog.pg_namespace', 'pg_catalog.pg_auth_members'})

    def test_all_three_identity_roots_are_observed(self):
        self.assertIn('r.rolname = CURRENT_USER', self.sql)
        self.assertIn('r.rolname = SESSION_USER', self.sql)
        self.assertIn("SELECT 'schema-owner', n.nspowner", self.sql)
        self.assertEqual(self.sql.count("n.nspname = 'i_mortal_market_requests_v1'"), 2)
        self.assertIn('LEFT JOIN pg_catalog.pg_roles AS o', self.sql)

    def test_transitive_reachability_deduplicates_instead_of_growing_paths(self):
        self.assertRegex(self.sql, r'^WITH RECURSIVE seeds')
        self.assertIn('SELECT s.label, s.role_oid FROM seeds AS s\n    UNION\n', self.sql)
        self.assertNotIn('UNION ALL', self.sql)
        self.assertIn('m.member = r.role_oid', self.sql)
        self.assertIn('m.member = reach.role_oid', self.sql)

    def test_privileged_flags_and_all_grant_options_are_retained(self):
        for field in ('rolcanlogin', 'rolsuper', 'rolinherit', 'rolbypassrls', 'rolcreaterole', 'rolcreatedb', 'rolreplication', 'admin_option', 'inherit_option', 'set_option'):
            self.assertIn('.' + field, self.sql)
        self.assertNotRegex(self.sql, r'WHERE[^\n]*(admin_option|inherit_option|set_option)')
        self.assertIn('grantor_role.oid = m.grantor', self.sql)

if __name__ == '__main__':
    unittest.main(verbosity=2)
