"""I_Mortal public catalog metadata review, NOT native database admission.

No capture/query, connection or credentials here. A caller-computed expected
digest is not independent approval. Native code must authenticate live capture,
enroll expected pins independently and verify current store/restore authority.
"""
from dataclasses import dataclass
import hashlib
import json
import re


def _deny():
    raise ValueError('PUBLIC_MARKET_CATALOG_REVIEW_REQUIRED') from None


def _hash(value):
    return type(value) is str and re.fullmatch(r'[a-f0-9]{64}', value) is not None and value != '0'*64


def _name(value):
    return type(value) is str and re.fullmatch(r'[a-z][a-z0-9_]{0,62}', value) is not None


def _flags(value, expected):
    return (type(value) is dict and set(value) == set(expected)
            and all(type(value[k]) is bool and value[k] is v for k,v in expected.items()))


@dataclass(frozen=True, slots=True)
class MarketCatalogReview:
    catalog_digest: str
    database_ref: str
    store_epoch: str
    runtime_role: str
    schema_owner: str
    kind: str = 'unverified-public-market-catalog-review'


def inspect_market_catalog(wire, *, expected_sha256):
    """Inspect exact canonical public bytes; return no authority/capability."""
    try:
        if type(wire) is not bytes or not 1 <= len(wire) <= 32768 or not _hash(expected_sha256):
            _deny()
        value = json.loads(wire.decode('utf-8', errors='strict'))
        fields = {'protocol','database_ref','store_epoch','schema','runtime_role','session_role',
                  'owner_role','runtime_flags','owner_flags','memberships','connection_flags','functions','tables'}
        if type(value) is not dict or set(value) != fields:
            _deny()
        encoded = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':')).encode('ascii')
        digest = hashlib.sha256(wire).hexdigest()
        if encoded != wire or digest != expected_sha256:
            _deny()
        role, owner = value['runtime_role'], value['owner_role']
        if (value['protocol'] != 'imortal-market-journal-catalog-v1'
                or not _hash(value['database_ref']) or not _hash(value['store_epoch'])
                or value['schema'] != 'i_mortal_market_requests_v1'
                or not _name(role) or not _name(owner) or role == owner or value['session_role'] != role):
            _deny()
        flags = dict(login=False,superuser=False,inherit=False,bypass_rls=False,
                     create_role=False,create_database=False,replication=False)
        if not _flags(value['owner_flags'], flags) or not _flags(value['runtime_flags'], {**flags,'login':True}):
            _deny()
        if type(value['memberships']) is not list or value['memberships']:
            _deny()
        connection = dict(tls=True,schema_usage=True,schema_create=False,database_owner=False,
                          database_create=False,database_temp=False,public_schema_create=False,
                          public_schema_usage=False,transaction_read_only=False,
                          replication_parameter_set=False,replication_parameter_alter_system=False,
                          can_set_owner=False)
        if not _flags(value['connection_flags'], connection):
            _deny()
        functions = value['functions']
        signatures = (
            'i_mortal_market_requests_v1.record_outcome(bytea,bytea,bytea,bytea,bytea,bytea,bigint,text)',
            'i_mortal_market_requests_v1.reserve(bytea,bytea,bytea,bytea,bytea,bytea,bigint)')
        if type(functions) is not list or len(functions) != 2:
            _deny()
        for row, signature in zip(functions, signatures):
            if (type(row) is not dict or set(row) != {'signature','owner','definition_sha256',
                    'search_path','security_definer','runtime_execute','public_execute','runtime_can_alter'}
                    or row['signature'] != signature or row['owner'] != owner
                    or not _hash(row['definition_sha256']) or type(row['search_path']) is not list
                    or row['search_path'] != ['pg_catalog']
                    or row['security_definer'] is not True or row['runtime_execute'] is not True
                    or row['public_execute'] is not False or row['runtime_can_alter'] is not False):
                _deny()
        tables = value['tables']
        if type(tables) is not list or len(tables) != 2:
            _deny()
        for row, name in zip(tables, ('limits','requests')):
            if (type(row) is not dict or set(row) != {'name','owner','definition_sha256',
                    'runtime_privileges','public_privileges','primary_key','unique_keys','states'}
                    or row['name'] != name or row['owner'] != owner or not _hash(row['definition_sha256'])
                    or type(row['runtime_privileges']) is not list or row['runtime_privileges']
                    or type(row['public_privileges']) is not list or row['public_privileges']):
                _deny()
            expected = (['singleton'],[],[]) if name == 'limits' else (
                ['account_ref','request_id'],[['reservation_id']],['reserved','observed','uncertain'])
            if any(type(row[k]) is not list or row[k] != v
                   for k,v in zip(('primary_key','unique_keys','states'), expected)):
                _deny()
        return MarketCatalogReview(digest,value['database_ref'],value['store_epoch'],role,owner)
    except Exception:
        _deny()
