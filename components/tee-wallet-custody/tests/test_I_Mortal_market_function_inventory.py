"""I_Mortal static routine diagnostic checks; not database acceptance."""
from pathlib import Path
import re
import unittest

QUERY=Path(__file__).resolve().parents[3]/'deployment/registration-core/native-challenges/I_Mortal-market-function-inventory-v1.sql'

class Tests(unittest.TestCase):
    def setUp(self):
        self.sql=re.sub(r'--[^\n]*','',QUERY.read_text()).strip()

    def test_fixed_single_catalog_statement_without_application_invocation(self):
        self.assertEqual(self.sql.count(';'),1)
        self.assertTrue(self.sql.endswith(';'))
        self.assertNotIn('$',self.sql)
        self.assertNotRegex(self.sql.lower(),r'\b(insert|update|delete|merge|create|alter|drop|grant|revoke|execute|copy|call|do|set|pg_authid|rolpassword)\b')
        relations=set(re.findall(r'\b(?:FROM|JOIN)\s+([a-z_.]+)',self.sql))
        self.assertEqual(relations,{'pg_catalog.pg_proc','pg_catalog.pg_namespace','pg_catalog.pg_roles','pg_catalog.pg_language'})
        self.assertNotRegex(self.sql,r'\bi_mortal_market_requests_v1\.\w+\s*\(')

    def test_all_overloads_are_observed_instead_of_filtering_to_expected_kind(self):
        self.assertIn("n.nspname = 'i_mortal_market_requests_v1'",self.sql)
        self.assertIn("p.proname IN ('reserve', 'record_outcome')",self.sql)
        self.assertNotRegex(self.sql,r'(?:WHERE|AND)[^\n]*p.prokind')
        self.assertIn('pg_catalog.pg_get_function_identity_arguments(p.oid)',self.sql)

    def test_definition_only_returned_as_utf8_sha256_hex(self):
        self.assertIn('pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(',self.sql)
        self.assertIn("pg_catalog.pg_get_functiondef(p.oid), 'UTF8'",self.sql)
        self.assertIn(")), 'hex')",self.sql)
        self.assertEqual(self.sql.count('pg_get_functiondef'),1)
        self.assertNotRegex(self.sql,r'\bp\.(prosrc|probin)\b')

    def test_unsupported_routine_kind_has_no_invented_definition_hash(self):
        self.assertIn("CASE WHEN p.prokind IN ('f', 'p') THEN",self.sql)
        self.assertIn('ELSE NULL END AS definition_sha256',self.sql)

    def test_security_settings_do_not_echo_arbitrary_configuration(self):
        self.assertIn("p.proconfig = ARRAY['search_path=pg_catalog']::pg_catalog.text[]",self.sql)
        self.assertEqual(self.sql.count('p.proconfig'),1)
        for field in ('prokind','prosecdef','proleakproof','proisstrict','proretset','provolatile','proparallel','prosupport','provariadic'):
            self.assertIn('p.'+field,self.sql)
        self.assertIn('owner_role.rolname AS owner_name',self.sql)
        self.assertIn('language.lanname AS language_name',self.sql)

if __name__=='__main__':unittest.main(verbosity=2)
