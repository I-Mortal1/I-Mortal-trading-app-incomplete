"""I_Mortal prepared SQL SOURCE contract checks; never connects to PostgreSQL."""
from pathlib import Path
import re,unittest
ROOT=Path(__file__).resolve().parents[3]
PATH=ROOT/'deployment/registration-core/native-challenges/I_Mortal-market-requests-v1.sql'
SQL=re.sub(r'--[^\n]*','',PATH.read_text(encoding='utf-8'))
class Tests(unittest.TestCase):
 def test_schema_and_public_privileges_are_closed(self):
  self.assertIn('REVOKE ALL ON SCHEMA i_mortal_market_requests_v1 FROM PUBLIC;',SQL)
  self.assertIn('REVOKE ALL ON ALL TABLES IN SCHEMA i_mortal_market_requests_v1 FROM PUBLIC;',SQL)
  self.assertIn('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA i_mortal_market_requests_v1 FROM PUBLIC;',SQL)
  self.assertNotRegex(SQL,r'\bGRANT\b')
 def test_owner_cannot_be_login_admin_or_database_owner(self):
  for condition in ['r.rolcanlogin','r.rolinherit','r.rolsuper','r.rolbypassrls','r.rolcreaterole','r.rolcreatedb','r.rolreplication','pg_catalog.pg_auth_members','datdba=r.oid']:
   self.assertIn(condition,SQL)
 def test_atomic_account_request_identity_excludes_epoch_and_catalog(self):
  self.assertEqual(re.findall(r'PRIMARY KEY\(([^)]+)\)',SQL),['account_ref,request_id'])
  self.assertIn('reservation_id bytea NOT NULL UNIQUE',SQL)
 def test_reserve_conflict_never_updates_or_returns_existing_authority(self):
  reserve=SQL.split('CREATE FUNCTION i_mortal_market_requests_v1.reserve(',1)[1].split('CREATE FUNCTION',1)[0]
  self.assertIn('ON CONFLICT DO NOTHING;',reserve);self.assertIn('IF FOUND THEN RETURN p_reservation;',reserve)
  self.assertNotIn('DO UPDATE',reserve);self.assertNotIn('SELECT reservation_id',reserve)
 def test_fixed_binary_fields_and_short_expiry(self):
  for field,size in [('account',32),('request',16),('digest',32),('epoch',32),('catalog',32),('reservation',16)]:
   self.assertIn(f'p_{field} IS NULL OR octet_length(p_{field})<>{size}',SQL)
  self.assertIn('p_expires_ms<=now_ms OR p_expires_ms>now_ms+5000',SQL)
 def test_capacity_checks_share_serialized_limits_lock(self):
  self.assertIn('WHERE singleton FOR UPDATE;',SQL)
  self.assertIn('VALUES(true,10000,1000)',SQL)
  self.assertIn('requests)>=maximum',SQL);self.assertIn('WHERE account_ref=p_account)>=per_account',SQL)
 def test_no_tombstone_deletion_reset_or_dynamic_sql(self):
  self.assertNotRegex(SQL,r'\b(?:DELETE|TRUNCATE|DROP|EXECUTE)\b')
  self.assertNotIn("SET state='reserved'",SQL)
 def test_terminal_outcome_requires_complete_reservation_binding(self):
  outcome=SQL.split('CREATE FUNCTION i_mortal_market_requests_v1.record_outcome(',1)[1]
  for field,param in [('account_ref','p_account'),('request_id','p_request'),('request_digest','p_digest'),('epoch_ref','p_epoch'),('catalog_ref','p_catalog'),('reservation_id','p_reservation'),('expires_ms','p_expires_ms')]:
   self.assertIn(field+'='+param,outcome)
  self.assertIn("AND state='reserved'",outcome);self.assertIn("p_outcome NOT IN ('observed','uncertain')",outcome)
 def test_only_two_fixed_definer_operations(self):
  self.assertEqual(re.findall(r'CREATE FUNCTION ([a-z0-9_.]+)',SQL),['i_mortal_market_requests_v1.reserve','i_mortal_market_requests_v1.record_outcome'])
  self.assertEqual(SQL.count('SECURITY DEFINER SET search_path=pg_catalog'),2)
 def test_no_provider_cursor_prompt_credential_or_raw_request_columns(self):
  table=SQL.split('CREATE TABLE i_mortal_market_requests_v1.requests (',1)[1].split(');',1)[0]
  self.assertNotRegex(table,r'\b(?:password|secret|cursor|prompt|request_wire|private_key|connection_string)\b')
 def test_migration_is_one_transaction_without_runtime_role_creation(self):
  self.assertTrue(SQL.strip().startswith('BEGIN;'));self.assertTrue(SQL.strip().endswith('COMMIT;'))
  self.assertNotRegex(SQL,r'\bCREATE\s+(?:ROLE|USER|EXTENSION)\b')
 def test_contract_explicitly_denies_uncertain_commit_and_restore_replay(self):
  text=(ROOT/'deployment/registration-core/native-challenges/I_Mortal-market-journal-contract.md').read_text()
  for phrase in ['waits for transaction commit acknowledgment','lost/uncertain database response cannot authorize','restored old database must not revive','Static checks and','Production and builds remain denied']:
   self.assertIn(phrase,text)
if __name__=='__main__':unittest.main(verbosity=2)
