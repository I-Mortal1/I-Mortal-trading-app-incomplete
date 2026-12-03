#!/usr/bin/env python3
"""Fresh local PostgreSQL schema-owner acceptance fixture. No cloud/production DB."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import shlex
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--postgres-root',type=Path,required=True)
    parser.add_argument('--adapter-python',type=Path,help='Existing isolated Python with psycopg/cryptography for the full registration SQL receipt. Omit for a schema-only diagnostic.')
    parser.add_argument('--adapter-entry',type=Path,help='Reviewed adapter entry for a sealed Python dependency tree')
    parser.add_argument('--postgres-dependency-root',type=Path,help='Read-only PostgreSQL companion library tree')
    parser.add_argument('--adapter-timeout-seconds',type=int,default=180,
                        help='Bounded per-suite local fixture budget; changes no production deadline')
    args=parser.parse_args();pg=args.postgres_root
    if not 180<=args.adapter_timeout_seconds<=900:raise SystemExit('BOUNDED_LOCAL_FIXTURE_BUDGET_REQUIRED')
    if args.adapter_python is not None:
        adapter = args.adapter_python
        if not adapter.is_absolute() or not adapter.is_file():
            raise SystemExit('EXISTING_ADAPTER_PYTHON_REQUIRED')
    if args.adapter_entry is not None:
        entry = args.adapter_entry
        if (args.adapter_python is None or not entry.is_absolute()
                or entry.resolve(strict=True) != entry or not entry.is_file()):
            raise SystemExit('CANONICAL_ADAPTER_ENTRY_REQUIRED')
    if not pg.is_absolute() or pg.resolve()!=pg:raise SystemExit('Canonical existing PostgreSQL tools required')
    binary=pg/'usr/lib/postgresql/18/bin'
    for name in ('initdb','pg_ctl','psql'):
        if not (binary/name).is_file():raise SystemExit('Existing PostgreSQL 18 tools required')
    source=ROOT/'deployment/registration-core/postgres/001-auth-state.sql'
    raw=source.read_bytes();migration=raw.decode('utf-8')
    grants_source=source.with_name('002-runtime-grants.sql');grants_raw=grants_source.read_bytes();grants=grants_raw.decode('utf-8')
    catalog_source=source.with_name('schema-profile-query.sql');catalog_raw=catalog_source.read_bytes();catalog_query=catalog_raw.decode('utf-8')
    expected_query=catalog_query[catalog_query.index('SELECT jsonb_build_object('):].strip()[:-1]+' INTO catalog_profile;'
    embedded_query=grants.split(' -- BEGIN REVIEWED CATALOG QUERY\n',1)[1].split('\n -- END REVIEWED CATALOG QUERY',1)[0]
    if embedded_query!=expected_query:raise SystemExit('Reviewed catalog query differs from embedded guard')
    identity_source=source.with_name('003-connection-identity-check.sql');identity_raw=identity_source.read_bytes();identity=identity_raw.decode('utf-8')
    library_dirs = [pg / 'usr/lib/x86_64-linux-gnu']
    if args.postgres_dependency_root is not None:
        dependency = args.postgres_dependency_root
        if not dependency.is_absolute() or dependency.resolve(strict=True) != dependency or not dependency.is_dir():
            raise SystemExit('CANONICAL_POSTGRES_DEPENDENCY_ROOT_REQUIRED')
        library_dirs.append(dependency / 'usr/lib/x86_64-linux-gnu')
    completed=False
    work=Path(tempfile.mkdtemp(prefix='imortal-schema-owner-',dir='/tmp'));socket=work/'socket';socket.mkdir(mode=0o700)
    cluster=work/'cluster';env=dict(PATH='/usr/bin:/bin',LANG='C',LD_LIBRARY_PATH=os.pathsep.join(map(str,library_dirs)),
        PGHOST=str(socket),PGPORT='55441',PGUSER='imortal_fixture_admin',PGDATABASE='postgres',PGPASSFILE='/dev/null',PGCONNECT_TIMEOUT='5')
    def run(command,**kwargs):return subprocess.run(list(map(str,command)),env=env,timeout=kwargs.pop('timeout',60),**kwargs)
    def sql(text,database='postgres',success=True):
        result=run([binary/'psql','-X','-w','-qAt','-v','ON_ERROR_STOP=1','-d',database],input=text,text=True,capture_output=True)
        if (result.returncode==0)!=success:raise RuntimeError('FIXTURE_SQL_RESULT_UNEXPECTED')
        return result.stdout.strip()
    cases=[('safe','NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION',None,True)]
    for attribute in ('LOGIN','SUPERUSER','BYPASSRLS','CREATEROLE','CREATEDB','REPLICATION'):
        cases.append(('direct_'+attribute.lower(),attribute if attribute=='LOGIN' else 'NOLOGIN '+attribute,None,False))
    for attribute in ('SUPERUSER','BYPASSRLS','CREATEROLE','CREATEDB','REPLICATION'):
        cases.append(('member_'+attribute.lower(),'NOLOGIN',attribute,False))
    cases.append(('indirect_superuser','NOLOGIN','INDIRECT_SUPERUSER',False))
    cases.append(('member_ordinary','NOLOGIN','ORDINARY',False))
    cases.append(('member_server_file_writer','NOLOGIN','PREDEFINED_FILE_WRITER',False))
    cases.append(('database_owner','NOLOGIN','DATABASE_OWNER',False))
    started=False;stopped=False;results=[];functional=None;drift=[];safe_write=False;runtime_cases=[];grants_reapplied=False;policy_profile=None;catalog_profile=None;catalog_sha=None;identity_cases=[];adapter_result=None
    try:
        result=run([binary/'initdb','-D',cluster,'-L',pg/'usr/share/postgresql/18','--auth-local=trust','--auth-host=reject',
                    '--no-locale','--encoding=UTF8','-U','imortal_fixture_admin'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        if result.returncode:raise RuntimeError('LOCAL_FIXTURE_INIT_FAILED')
        started=True
        # Match the reviewed PostgreSQL 18 fixture's synchronous I/O profile.
        options=f"-k {socket} -c listen_addresses='' -c unix_socket_permissions=0700 -c io_method=sync -p 55441"
        result=run([binary/'pg_ctl','-D',cluster,'-l',work/'postgres.log','-o',options,'-w','start'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        if result.returncode:raise RuntimeError('LOCAL_FIXTURE_START_FAILED')
        for index,(name,attributes,parent,accepted) in enumerate(cases):
            role='fixture_owner_'+str(index);database='fixture_db_'+str(index)
            sql(f'CREATE ROLE {role} {attributes};')
            if parent=='DATABASE_OWNER':pass
            elif parent=='PREDEFINED_FILE_WRITER':sql(f'GRANT pg_write_server_files TO {role};')
            elif parent:
                powerful='fixture_power_'+str(index)
                privilege='' if parent=='ORDINARY' else 'SUPERUSER' if parent=='INDIRECT_SUPERUSER' else parent
                sql(f'CREATE ROLE {powerful} NOLOGIN {privilege};')
                if parent=='INDIRECT_SUPERUSER':
                    bridge='fixture_bridge_'+str(index);sql(f'CREATE ROLE {bridge} NOLOGIN; GRANT {powerful} TO {bridge}; GRANT {bridge} TO {role};')
                else:sql(f'GRANT {powerful} TO {role};')
            sql(f'CREATE DATABASE {database}'+(f' OWNER {role}' if parent=='DATABASE_OWNER' else '')+';')
            sql(f'GRANT CREATE ON DATABASE {database} TO {role};')
            sql(f'SET ROLE {role};'+migration,database,accepted)
            exists=sql("SELECT count(*) FROM pg_catalog.pg_namespace WHERE nspname='imortal_auth';",database)
            if exists!=('1' if accepted else '0'):raise RuntimeError('SCHEMA_CREATION_NOT_ATOMIC')
            results.append({'case':name,'migration_accepted':accepted,'expected_behavior_verified':True})
            if index:sql(f'DROP DATABASE {database};')  # Only this fresh fixture's synthetic DB.
        account='aa'*32
        create=("SET ROLE fixture_owner_0; SET imortal.account_ref='"+account+"'; SELECT imortal_auth.create_account("
            "decode('"+account+"','hex'),'00000000-0000-4000-8000-000000000001',decode(repeat('bb',32),'hex'),"
            "'00000000-0000-4000-8000-000000000002','00000000-0000-4000-8000-000000000003',"
            "decode(repeat('cc',12),'hex'),decode(repeat('00',1040),'hex'),decode(repeat('dd',32),'hex'));")
        for attribute in ('LOGIN','SUPERUSER','BYPASSRLS','CREATEROLE','CREATEDB','REPLICATION'):
            sql('ALTER ROLE fixture_owner_0 '+attribute+';')
            sql(create,'fixture_db_0',False)
            if sql('SELECT count(*) FROM imortal_auth.accounts;','fixture_db_0')!='0':raise RuntimeError('OWNER_DRIFT_WROTE_STATE')
            sql('ALTER ROLE fixture_owner_0 NO'+attribute+';');drift.append(attribute)
        sql('CREATE ROLE fixture_drift_parent NOLOGIN;')
        for parent in ('fixture_drift_parent','pg_write_server_files'):
            sql(f'GRANT {parent} TO fixture_owner_0;');sql(create,'fixture_db_0',False)
            if sql('SELECT count(*) FROM imortal_auth.accounts;','fixture_db_0')!='0':raise RuntimeError('OWNER_DRIFT_WROTE_STATE')
            sql(f'REVOKE {parent} FROM fixture_owner_0;');drift.append('membership:'+parent)
        if sql(create,'fixture_db_0')!='1':raise RuntimeError('SAFE_OWNER_WRITE_FAILED')
        safe_write=True
        # The sealed mount provides the loader and libpq under their fixed
        # paths. Preserve the legacy wrapper for other fixture invocations.
        sql('CREATE DATABASE imortal_auth_migration_test;')
        fixture_psql = binary / 'psql'
        if args.adapter_entry is None:
            fixture_psql = work / 'fixture-psql'
            fixture_psql.write_text('#!/bin/sh\nexec /usr/bin/env LD_LIBRARY_PATH='
                                    + shlex.quote(env['LD_LIBRARY_PATH']) + ' '
                                    + shlex.quote(str(binary / 'psql')) + ' "$@"\n')
            fixture_psql.chmod(0o700)
        fixture_env={k:v for k,v in env.items() if not k.startswith('PG') or k in ('PGHOST','PGPORT','PGUSER','PGDATABASE')}
        fixture_env.update(PGDATABASE='imortal_auth_migration_test',IMORTAL_DISPOSABLE_DATABASE='yes',
            IMORTAL_TEST_PSQL=str(fixture_psql),PYTHONPYCACHEPREFIX=str(work/'bytecode'))
        checked=subprocess.run([sys.executable,'-B',str(ROOT/'deployment/registration-core/postgres/test_auth_state.py')],
            env=fixture_env,capture_output=True,text=True,timeout=120)
        if checked.returncode:raise RuntimeError('ACCOUNT_SESSION_SQL_FIXTURE_FAILED')
        functional=json.loads(checked.stdout)
        if (type(functional.get('checks')) is not int or functional['checks']<25
                or functional.get('concurrent_session_limit_enforced') is not True
                or functional.get('production_ready') is not False):raise RuntimeError('SQL_FIXTURE_RESULT_INVALID')
        # The functional suite applied 002 under the dedicated owner. Verify
        # applying the same reviewed least-privilege grants is non-destructive.
        sql('SET ROLE imortal_auth_owner;'+grants,'imortal_auth_migration_test')
        # The restriction is scoped to authentication data, not unrelated tables.
        sql('CREATE TABLE public.fixture_unrelated(id integer); CREATE PUBLICATION fixture_unrelated_export FOR TABLE public.fixture_unrelated;','imortal_auth_migration_test')
        sql('SET ROLE imortal_auth_owner;'+grants,'imortal_auth_migration_test')
        sql('DROP PUBLICATION fixture_unrelated_export; DROP TABLE public.fixture_unrelated;','imortal_auth_migration_test')
        grants_reapplied=True
        policy_profile=json.loads(sql("SELECT json_agg(json_build_object('table',c.relname,'using',pg_get_expr(p.polqual,p.polrelid),'check',pg_get_expr(p.polwithcheck,p.polrelid)) ORDER BY c.relname) FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='imortal_auth';",'imortal_auth_migration_test'))
        rendered=sql('SET search_path=pg_catalog,pg_temp;'+catalog_query,'imortal_auth_migration_test')
        catalog_sha=hashlib.sha256(rendered.encode('utf-8')).hexdigest();catalog_profile=json.loads(rendered)
        invalid=[]
        for attribute in ('LOGIN','SUPERUSER','BYPASSRLS','CREATEROLE','CREATEDB','REPLICATION'):
            invalid.append(('runtime_'+attribute.lower(),'ALTER ROLE imortal_auth_runtime '+attribute+';',
                'ALTER ROLE imortal_auth_runtime NO'+attribute+';'))
        for parent in ('fixture_drift_parent','imortal_auth_owner'):
            invalid.append(('membership_'+parent,f'GRANT {parent} TO imortal_auth_runtime;',f'REVOKE {parent} FROM imortal_auth_runtime;'))
        invalid.extend([
            ('schema_create','GRANT CREATE ON SCHEMA imortal_auth TO imortal_auth_runtime;',''),
            ('table_update','GRANT UPDATE ON imortal_auth.accounts TO imortal_auth_runtime;',''),
            ('column_update','GRANT UPDATE(email_lookup_mac) ON imortal_auth.accounts TO imortal_auth_runtime;',''),
            ('helper_execute','GRANT EXECUTE ON FUNCTION imortal_auth.require_scope(bytea) TO imortal_auth_runtime;',''),
            ('table_grant_option','GRANT SELECT ON imortal_auth.accounts TO imortal_auth_runtime WITH GRANT OPTION;',''),
            ('column_grant_option','GRANT SELECT(email_lookup_mac) ON imortal_auth.accounts TO imortal_auth_runtime WITH GRANT OPTION;',''),
            ('function_grant_option','GRANT EXECUTE ON FUNCTION imortal_auth.create_account(bytea,uuid,bytea,uuid,uuid,bytea,bytea,bytea) TO imortal_auth_runtime WITH GRANT OPTION;',''),
            ('schema_grant_option','GRANT USAGE ON SCHEMA imortal_auth TO imortal_auth_runtime WITH GRANT OPTION;',''),
            ('rls_disabled','ALTER TABLE imortal_auth.records DISABLE ROW LEVEL SECURITY;',''),
            ('rls_not_forced','ALTER TABLE imortal_auth.records NO FORCE ROW LEVEL SECURITY;',''),
            ('function_search_path','ALTER FUNCTION imortal_auth.create_account(bytea,uuid,bytea,uuid,uuid,bytea,bytea,bytea) SET search_path=public,pg_catalog;',''),
            ('helper_search_path_reset','ALTER FUNCTION imortal_auth.require_scope(bytea) RESET ALL;',''),
            ('entry_invoker','ALTER FUNCTION imortal_auth.create_account(bytea,uuid,bytea,uuid,uuid,bytea,bytea,bytea) SECURITY INVOKER;',''),
            ('helper_definer','ALTER FUNCTION imortal_auth.require_scope(bytea) SECURITY DEFINER;',''),
            ('helper_body_replaced','CREATE OR REPLACE FUNCTION imortal_auth.require_scope(p_account bytea) RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$ BEGIN RETURN; END $$;',''),
            ('extra_permissive_policy','CREATE POLICY injected_policy ON imortal_auth.records USING (true);',''),
            ('using_policy_replaced','ALTER POLICY account_scope ON imortal_auth.records USING (true);',''),
            ('check_policy_replaced','ALTER POLICY account_scope ON imortal_auth.records WITH CHECK (true);',''),
            ('policy_renamed','ALTER POLICY account_scope ON imortal_auth.records RENAME TO unexpected;',''),
            ('policy_roles_changed','ALTER POLICY account_scope ON imortal_auth.records TO imortal_auth_owner;',''),
            ('email_unique_dropped','ALTER TABLE imortal_auth.accounts DROP CONSTRAINT accounts_email_lookup_mac_key;',''),
            ('account_length_check_dropped','ALTER TABLE imortal_auth.accounts DROP CONSTRAINT accounts_account_ref_check;',''),
            ('ciphertext_check_dropped','ALTER TABLE imortal_auth.records DROP CONSTRAINT records_ciphertext_check;',''),
            ('session_account_fk_dropped','ALTER TABLE imortal_auth.sessions DROP CONSTRAINT sessions_account_ref_fkey;',''),
            ('nonce_primary_key_dropped','ALTER TABLE imortal_auth.used_nonces DROP CONSTRAINT used_nonces_pkey;',''),
            ('operation_primary_key_dropped','ALTER TABLE imortal_auth.operations DROP CONSTRAINT operations_pkey;',''),
            ('nonce_nullable','ALTER TABLE imortal_auth.records ALTER COLUMN nonce DROP NOT NULL;',''),
            ('unexpected_column','ALTER TABLE imortal_auth.records ADD COLUMN unexpected text;',''),
            ('unexpected_default',"ALTER TABLE imortal_auth.records ALTER COLUMN nonce SET DEFAULT decode(repeat('00',12),'hex');",''),
            ('session_index_dropped','DROP INDEX imortal_auth.sessions_active_lookup;',''),
            ('unexpected_trigger','CREATE FUNCTION public.fixture_trigger() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$; CREATE TRIGGER injected BEFORE INSERT ON imortal_auth.records FOR EACH ROW EXECUTE FUNCTION public.fixture_trigger();',''),
            ('unexpected_rule','CREATE RULE injected_rule AS ON INSERT TO imortal_auth.operations DO ALSO NOTHING;',''),
            ('auth_table_publication','CREATE PUBLICATION fixture_export FOR TABLE imortal_auth.accounts;',''),
            ('auth_schema_publication','CREATE PUBLICATION fixture_export FOR TABLES IN SCHEMA imortal_auth;',''),
            ('all_tables_publication','CREATE PUBLICATION fixture_export FOR ALL TABLES;',''),
            ('foreign_key_triggers_disabled','ALTER TABLE imortal_auth.sessions DISABLE TRIGGER ALL;',''),
            ('foreign_key_triggers_replica_only',"DO $$ DECLARE trigger_name text; BEGIN SELECT tgname INTO STRICT trigger_name FROM pg_catalog.pg_trigger WHERE tgrelid='imortal_auth.sessions'::regclass AND tgisinternal ORDER BY tgname LIMIT 1; EXECUTE format('ALTER TABLE imortal_auth.sessions ENABLE REPLICA TRIGGER %I',trigger_name); END $$;",''),
        ])
        for role in ('imortal_auth_owner','imortal_auth_runtime'):
            for privilege in ('SET','ALTER SYSTEM'):
                invalid.append((role+'_'+privilege.lower().replace(' ','_')+'_replication_role',
                    f'GRANT {privilege} ON PARAMETER session_replication_role TO {role};',
                    f'REVOKE {privilege} ON PARAMETER session_replication_role FROM {role};'))
            invalid.append((role+'_replica_default',
                f'ALTER ROLE {role} SET session_replication_role=replica;',
                f'ALTER ROLE {role} RESET session_replication_role;'))
        for index,(name,setup,restore) in enumerate(invalid):
            database='fixture_runtime_'+str(index);sql(f'CREATE DATABASE {database};')
            sql(f'GRANT CREATE ON DATABASE {database} TO imortal_auth_owner;')
            sql('SET ROLE imortal_auth_owner;'+migration,database)
            sql(setup,database);sql('SET ROLE imortal_auth_owner;'+grants,database,False)
            if sql("SELECT count(*) FROM information_schema.role_table_grants WHERE grantee='imortal_auth_runtime' AND table_schema='imortal_auth' AND table_name='used_nonces' AND privilege_type='SELECT';",database)!='0':
                raise RuntimeError('FAILED_GRANTS_CHANGED_RUNTIME_ACCESS')
            if restore:sql(restore)
            runtime_cases.append({'case':name,'unsafe_grants_denied':True,'no_additional_access_granted':True})
            sql(f'DROP DATABASE {database};')
        # Real synthetic LOGIN on private trust socket, not admin SET ROLE.
        database='imortal_auth_migration_test'
        sql('CREATE ROLE fixture_app_login LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION; GRANT imortal_auth_runtime TO fixture_app_login;',database)
        def identity_check(accepted=True,prefix=''):
            login_env=dict(env,PGUSER='fixture_app_login',PGDATABASE=database)
            result=subprocess.run([str(binary/'psql'),'-X','-w','-qAt','-v','ON_ERROR_STOP=1'],env=login_env,
                input=prefix+identity,text=True,capture_output=True,timeout=30)
            if (result.returncode==0)!=accepted:raise RuntimeError('LOGIN_IDENTITY_RESULT_UNEXPECTED')
        identity_check();identity_cases.append('safe_login_accepted')
        for attribute in ('SUPERUSER','BYPASSRLS','CREATEROLE','CREATEDB','REPLICATION'):
            sql('ALTER ROLE fixture_app_login '+attribute+';',database);identity_check(False)
            sql('ALTER ROLE fixture_app_login NO'+attribute+';',database);identity_cases.append('denied_'+attribute.lower())
        for attribute in ('LOGIN','SUPERUSER','BYPASSRLS','CREATEROLE','CREATEDB','REPLICATION'):
            sql('ALTER ROLE imortal_auth_runtime '+attribute+';',database);identity_check(False)
            sql('ALTER ROLE imortal_auth_runtime NO'+attribute+';',database);identity_cases.append('denied_runtime_'+attribute.lower())
        mutations=[
          ('runtime_replica_noinherit','GRANT imortal_auth_runtime TO fixture_app_login WITH INHERIT FALSE; GRANT SET ON PARAMETER session_replication_role TO imortal_auth_runtime;','REVOKE SET ON PARAMETER session_replication_role FROM imortal_auth_runtime; GRANT imortal_auth_runtime TO fixture_app_login WITH INHERIT TRUE;'),
          ('runtime_update_noinherit','GRANT imortal_auth_runtime TO fixture_app_login WITH INHERIT FALSE; GRANT UPDATE ON imortal_auth.accounts TO imortal_auth_runtime;','REVOKE UPDATE ON imortal_auth.accounts FROM imortal_auth_runtime; GRANT imortal_auth_runtime TO fixture_app_login WITH INHERIT TRUE;'),
          ('membership_admin','GRANT imortal_auth_runtime TO fixture_app_login WITH ADMIN OPTION;','REVOKE ADMIN OPTION FOR imortal_auth_runtime FROM fixture_app_login;'),
          ('missing_runtime','REVOKE imortal_auth_runtime FROM fixture_app_login;','GRANT imortal_auth_runtime TO fixture_app_login;'),
          ('extra_membership','GRANT fixture_drift_parent TO fixture_app_login;','REVOKE fixture_drift_parent FROM fixture_app_login;'),
          ('replica_permission','GRANT SET ON PARAMETER session_replication_role TO fixture_app_login;','REVOKE SET ON PARAMETER session_replication_role FROM fixture_app_login;'),
          ('replica_default','ALTER ROLE fixture_app_login SET session_replication_role=replica;','ALTER ROLE fixture_app_login RESET session_replication_role;'),
          ('direct_update','GRANT UPDATE ON imortal_auth.accounts TO fixture_app_login;','REVOKE UPDATE ON imortal_auth.accounts FROM fixture_app_login;'),
          ('schema_create','GRANT CREATE ON SCHEMA imortal_auth TO fixture_app_login;','REVOKE CREATE ON SCHEMA imortal_auth FROM fixture_app_login;'),
          ('database_create','GRANT CREATE ON DATABASE imortal_auth_migration_test TO fixture_app_login;','REVOKE CREATE ON DATABASE imortal_auth_migration_test FROM fixture_app_login;'),
        ]
        for name,setup,restore in mutations:
            sql(setup,database);identity_check(False);sql(restore,database);identity_cases.append('denied_'+name)
        identity_check(False,'SET ROLE imortal_auth_runtime;');identity_cases.append('denied_assumed_role')
        sql('GRANT imortal_auth_runtime TO fixture_app_login WITH INHERIT FALSE;',database)
        identity_check();identity_cases.append('safe_noinherit_login_accepted')
        sql('GRANT imortal_auth_runtime TO fixture_app_login WITH INHERIT TRUE;',database)
        identity_check();identity_cases.append('safe_login_restored')
        if args.adapter_python is not None:
            adapter_result={'checks':0,'skipped':0,'passed':False,'suites':{}}
            patterns=('test_auth_postgres.py','test_auth_postgres_integration.py','test_auth_postgres_fixture_safety.py',
                      'test_session_postgres_integration.py','test_auth_persistence.py','test_sql_initial_session.py')
            snapshots={ROOT/'components/tee-wallet-custody/tests'/name:(ROOT/'components/tee-wallet-custody/tests'/name).read_bytes() for name in patterns}
            for index,pattern in enumerate(patterns):
                database='fixture_ciphertext_adapter_'+str(index);sql(f'CREATE DATABASE {database};')
                adapter_env=dict(fixture_env,PGDATABASE=database,IMORTAL_DISPOSABLE_DATABASE='yes',PYTHONPYCACHEPREFIX=str(work/'adapter-bytecode'))
                program=("import unittest,json,sys; loader=unittest.TestLoader(); "
                    "suite=loader.discover('tests',pattern="+repr(pattern)+"); "
                    "result=unittest.TextTestRunner().run(suite); "
                    "print(json.dumps(dict(checks=result.testsRun,skipped=len(result.skipped),passed=result.wasSuccessful()))); "
                    "sys.exit(0 if result.wasSuccessful() and result.testsRun and not result.skipped else 1)")
                try:
                    argv = ([str(args.adapter_python), '-I', '-S', '-B', str(args.adapter_entry), pattern]
                            if args.adapter_entry is not None
                            else [str(args.adapter_python), '-B', '-c', program])
                    result=subprocess.run(argv,cwd=ROOT/'components/tee-wallet-custody',
                        env=adapter_env,text=True,capture_output=True,timeout=args.adapter_timeout_seconds)
                except subprocess.TimeoutExpired:
                    raise RuntimeError('LOCAL_SQL_ADAPTER_ACCEPTANCE_TIMEOUT') from None
                if result.returncode:
                    failure = None
                    if args.adapter_entry is not None and len(result.stdout) <= 4096:
                        try:
                            failure = json.loads(result.stdout).get('first_failure')
                        except (ValueError, AttributeError):
                            pass
                    adapter_result['failed_suite'] = pattern
                    adapter_result['first_failure'] = failure
                    raise RuntimeError('ACTUAL_CIPHERTEXT_ADAPTER_ACCEPTANCE_FAILED:'+pattern)
                row=json.loads(result.stdout)
                if row.get('passed') is not True or row.get('skipped')!=0 or type(row.get('checks')) is not int or row['checks']<1:
                    raise RuntimeError('ADAPTER_ACCEPTANCE_RESULT_INVALID')
                adapter_result['suites'][pattern]=row;adapter_result['checks']+=row['checks']
                sql(f'DROP DATABASE {database};')
            if any(path.read_bytes()!=raw for path,raw in snapshots.items()):raise RuntimeError('ADAPTER_TEST_CHANGED_DURING_RUN')
            adapter_result['passed']=True
        if source.read_bytes()!=raw or grants_source.read_bytes()!=grants_raw or catalog_source.read_bytes()!=catalog_raw or identity_source.read_bytes()!=identity_raw:raise RuntimeError('MIGRATION_CHANGED_DURING_TEST')
        completed=True
    finally:
        if started:
            result=run([binary/'pg_ctl','-D',cluster,'-m','fast','-w','stop'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            stopped=result.returncode==0
            if not stopped:stopped=run([binary/'pg_ctl','-D',cluster,'status'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==3
        else:stopped=True
        if stopped:shutil.rmtree(work)
        scope = ('synthetic-private-postgres-owner-grants-and-session-only'
                 if args.adapter_python is not None
                 else 'synthetic-private-postgres-schema-only')
        print(json.dumps({'scope':scope,'completed':completed,'passed':completed and stopped,'adapter_timeout_seconds':args.adapter_timeout_seconds,'cases':results,'runtime_owner_drift_denied':drift,'safe_owner_write_passed':safe_write,'account_session_checks':functional,'runtime_grants_cases':runtime_cases,'safe_grants_reapplication_passed':grants_reapplied,'policy_profile':policy_profile,'catalog_profile':catalog_profile,'catalog_profile_sha256':catalog_sha,'catalog_query_sha256':hashlib.sha256(catalog_raw).hexdigest(),'migration_sha256':hashlib.sha256(raw).hexdigest(),'runtime_grants_sha256':hashlib.sha256(grants_raw).hexdigest(),
            'actual_ciphertext_adapter_checks':adapter_result,'connection_identity_cases':identity_cases,'connection_identity_check_sha256':hashlib.sha256(identity_raw).hexdigest(),'fixture_stopped':stopped,'fixture_removed':stopped,'cloud_resources_modified':False,'hardware_attestation_verified':False,
            'production_ready':False,'registration_activated':False}))
    if not stopped:raise SystemExit('LOCAL_FIXTURE_STOP_UNCERTAIN; directory retained: '+str(work))


if __name__=='__main__':main()
