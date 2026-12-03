"""I_Mortal static ACL query checks, not PostgreSQL/permission acceptance."""
from pathlib import Path
import re
import unittest

QUERY=Path(__file__).resolve().parents[3]/'deployment/registration-core/native-challenges/I_Mortal-market-acl-inventory-v1.sql'

class Tests(unittest.TestCase):
    def setUp(self):
        self.sql=re.sub(r'--[^\n]*','',QUERY.read_text()).strip()

    def test_fixed_catalog_only_single_statement(self):
        self.assertEqual(self.sql.count(';'),1)
        self.assertTrue(self.sql.endswith(';'))
        self.assertNotIn('$',self.sql)
        self.assertNotRegex(self.sql.lower(),r'\b(insert|update|delete|merge|create|alter|drop|grant|revoke|execute|copy|call|do|set|pg_authid|rolpassword|rolconfig)\b')
        relations=set(re.findall(r'\b(?:FROM|JOIN)\s+([a-z_.]+)',self.sql))
        self.assertEqual(relations,{'objects','pg_catalog.pg_database','pg_catalog.pg_namespace','pg_catalog.pg_class','pg_catalog.pg_attribute','pg_catalog.pg_proc','pg_catalog.pg_roles'})

    def test_null_defaults_and_explicit_empty_acl_remain_distinct(self):
        self.assertIn('COALESCE(o.acl, pg_catalog.acldefault(o.kind, o.owner_oid))',self.sql)
        self.assertIn('o.acl IS NULL AS uses_default_acl',self.sql)
        self.assertIn('LEFT JOIN LATERAL pg_catalog.aclexplode(',self.sql)
        self.assertIn(') AS entry ON true',self.sql)

    def test_public_grants_and_owner_are_retained_independently(self):
        self.assertIn('entry.grantee = 0 AS grantee_is_public',self.sql)
        self.assertIn('owner_role.rolname AS owner_name',self.sql)
        self.assertIn('entry.privilege_type, entry.is_grantable',self.sql)
        self.assertNotRegex(self.sql,r'WHERE[^\n]*(grantee|grantor|privilege_type|is_grantable)')

    def test_all_fixed_object_classes_and_columns_included(self):
        for kind in ('d','n','r','c','f'):
            self.assertIn("'"+kind+"'::pg_catalog.\"char\"",self.sql)
        self.assertIn('a.attacl',self.sql)
        self.assertIn('a.attnum > 0 AND NOT a.attisdropped',self.sql)
        self.assertIn("n.nspname IN ('public', 'i_mortal_market_requests_v1')",self.sql)

    def test_overloads_are_reported_without_invoking_application_functions(self):
        self.assertIn('pg_catalog.pg_get_function_identity_arguments(p.oid)',self.sql)
        self.assertIn("p.proname IN ('reserve', 'record_outcome')",self.sql)
        self.assertNotIn('pg_get_functiondef',self.sql)
        self.assertNotRegex(self.sql,r'\bi_mortal_market_requests_v1\.\w+\s*\(')

if __name__=='__main__':unittest.main(verbosity=2)
