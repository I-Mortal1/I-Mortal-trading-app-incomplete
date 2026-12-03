"""I_Mortal disposable local PostgreSQL fixture; never connects to production."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import asyncio,hashlib,json,os,shutil,subprocess,sys,tempfile,time

ROOT=Path(__file__).resolve().parents[1]
PG=Path('/tmp/imortal-postgres-tools/root')
BIN=PG/'usr/lib/postgresql/18/bin'
SOURCE=ROOT/'deployment/registration-core/native-challenges/I_Mortal-market-requests-v1.sql'

def main():
    report=Path(sys.argv[1]).absolute()
    if (report.exists() or report.resolve()!=report or not report.is_relative_to(ROOT/'artifacts')
            or os.getuid()==0):raise SystemExit('FRESH_LOCAL_NONROOT_FIXTURE_REQUIRED')
    for name in ('postgres','initdb','pg_ctl','psql'):
        if not (BIN/name).is_file():raise SystemExit('EXISTING_PG18_TEST_TOOLS_REQUIRED')
    work=Path(tempfile.mkdtemp(prefix='I_Mortal-market-journal-',dir='/tmp'))
    work.chmod(0o700);sock=work/'socket';sock.mkdir(mode=0o700)
    cluster=work/'cluster';started=False;stopped=False;passed=[];failure=None
    env=dict(PATH='/usr/bin:/bin',LANG='C',LD_LIBRARY_PATH=str(PG/'usr/lib/x86_64-linux-gnu'),
             PGHOST=str(sock),PGPORT='55463',PGUSER='fixture_admin',PGDATABASE='postgres',
             PGPASSFILE='/dev/null',PGCONNECT_TIMEOUT='5')
    def run(args,**kw):return subprocess.run(list(map(str,args)),env=env,timeout=20,**kw)
    def sql(text,role='fixture_admin',ok=True,database='postgres'):
        cmd=[BIN/'psql','-X','-w','-qAt','-v','ON_ERROR_STOP=1','-U',role,'-d',database]
        r=run(cmd,input=text.encode(),capture_output=True)
        if (r.returncode==0)!=ok:raise AssertionError('LOCAL_SQL_EXPECTATION_FAILED')
        return r.stdout.decode().strip()
    def check(name,test):
        if not test:raise AssertionError(name)
        passed.append(name)
    def start():
        r=run([BIN/'pg_ctl','-D',cluster,'-l',work/'server.log','-o',f"-k {sock} -c listen_addresses='' -c unix_socket_permissions=0700 -p 55463",'-w','start'],capture_output=True)
        if r.returncode:raise AssertionError('LOCAL_SERVER_START_FAILED')
    def stop():
        r=run([BIN/'pg_ctl','-D',cluster,'-m','immediate','-w','stop'],capture_output=True)
        if r.returncode:raise AssertionError('LOCAL_SERVER_STOP_FAILED')
    def args(account=1,request=1,reservation=1,epoch=2,catalog=3,digest=9,expiry=None):
        def b(n,size):return f"decode('{n:0{size*2}x}','hex')"
        return ','.join([b(account,32),b(request,16),b(digest,32),b(epoch,32),b(catalog,32),b(reservation,16),str(expiry)])
    def reserve(**kw):
        if 'expiry' not in kw:kw['expiry']=int(sql("SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint"))+4900
        return sql('SELECT encode(i_mortal_market_requests_v1.reserve('+args(**kw)+"),'hex')",'fixture_runtime')
    def outcome(state='observed',**kw):
        return sql('SELECT i_mortal_market_requests_v1.record_outcome('+args(**kw)+f",'{state}')",'fixture_runtime')
    try:
        r=run([BIN/'initdb','-D',cluster,'-L',PG/'usr/share/postgresql/18','--auth-local=trust','--auth-host=reject','--no-locale','--encoding=UTF8','--wal-segsize=1','-U','fixture_admin'],capture_output=True)
        if r.returncode:raise AssertionError('LOCAL_INIT_FAILED')
        started=True;start()
        version=sql('SHOW server_version')
        migration=SOURCE.read_text()
        sql(migration,ok=False)
        check('admin_migration_rejected_atomically',sql("SELECT to_regnamespace('i_mortal_market_requests_v1') IS NULL")=='t')
        sql('CREATE ROLE fixture_owner NOLOGIN NOINHERIT; CREATE ROLE fixture_runtime LOGIN NOINHERIT; CREATE ROLE fixture_outsider LOGIN NOINHERIT; GRANT CREATE ON DATABASE postgres TO fixture_owner;')
        sql('SET ROLE fixture_owner;'+migration)
        sql('GRANT USAGE ON SCHEMA i_mortal_market_requests_v1 TO fixture_runtime; GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA i_mortal_market_requests_v1 TO fixture_runtime;')
        check('no_tcp_listener',sql("SHOW listen_addresses")=='')
        for command in ('SELECT * FROM i_mortal_market_requests_v1.requests','INSERT INTO i_mortal_market_requests_v1.requests DEFAULT VALUES','UPDATE i_mortal_market_requests_v1.requests SET state=state','DELETE FROM i_mortal_market_requests_v1.requests'):
            sql(command,'fixture_runtime',False)
        passed.append('runtime_direct_table_dml_denied')
        sql('SELECT i_mortal_market_requests_v1.reserve('+args(expiry=1)+')','fixture_outsider',False)
        passed.append('outsider_execute_denied')
        expiry=int(sql('SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint'))+4900
        check('reserve_success',bool(reserve(expiry=expiry)))
        check('same_account_request_replay_denied',not reserve(reservation=2,expiry=expiry))
        check('new_epoch_catalog_cannot_reset_replay',not reserve(reservation=3,epoch=7,catalog=8,expiry=expiry))
        check('outcome_wrong_expiry_denied',outcome(expiry=expiry+1)=='f')
        check('outcome_exact_binding_accepted',outcome(expiry=expiry)=='t')
        check('outcome_cannot_repeat',outcome(expiry=expiry)=='f')
        check('outcome_cannot_reopen',outcome(state='reserved',expiry=expiry)=='f')
        check('cross_account_same_request_allowed',bool(reserve(account=2,reservation=4)))
        check('reservation_identifier_collision_denied',not reserve(account=3,reservation=4))
        check('expired_request_denied',not reserve(account=4,reservation=5,expiry=1))
        check('overlong_request_denied',not reserve(account=4,reservation=5,expiry=expiry+60000))
        with ThreadPoolExecutor(max_workers=8) as pool:
            values=list(pool.map(lambda i:reserve(account=10,request=10,reservation=100+i),range(8)))
        check('eight_concurrent_duplicates_one_winner',sum(bool(v) for v in values)==1)
        stop();start()
        check('committed_replay_survives_crash_restart',not reserve(account=10,request=10,reservation=200))
        bound_expiry=int(sql('SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint'))+4900
        check('owner_drift_outcome_fixture_reserved',bool(reserve(account=40,request=40,reservation=400,expiry=bound_expiry)))
        for roleflag in ('LOGIN','SUPERUSER','INHERIT','BYPASSRLS','CREATEROLE','CREATEDB','REPLICATION'):
            sql('ALTER ROLE fixture_owner '+roleflag)
            try:
                check('owner_drift_'+roleflag.lower()+'_denied',not reserve(account=30,request=30,reservation=300))
                check('owner_drift_'+roleflag.lower()+'_outcome_denied',outcome(account=40,request=40,reservation=400,expiry=bound_expiry)=='f')
            finally:sql('ALTER ROLE fixture_owner NO'+roleflag)
        sql('CREATE ROLE fixture_parent NOLOGIN; GRANT fixture_parent TO fixture_owner;')
        try:
            check('owner_membership_reserve_denied',not reserve(account=30,request=30,reservation=300))
            check('owner_membership_outcome_denied',outcome(account=40,request=40,reservation=400,expiry=bound_expiry)=='f')
        finally:sql('REVOKE fixture_parent FROM fixture_owner')
        sql('ALTER DATABASE postgres OWNER TO fixture_owner')
        try:
            check('owner_database_ownership_reserve_denied',not reserve(account=30,request=30,reservation=300))
            check('owner_database_ownership_outcome_denied',outcome(account=40,request=40,reservation=400,expiry=bound_expiry)=='f')
        finally:sql('ALTER DATABASE postgres OWNER TO fixture_admin')
        check('safe_owner_outcome_restored',outcome(account=40,request=40,reservation=400,expiry=bound_expiry)=='t')
        # Synthetic transaction failure paths. No SQL result is a native receipt.
        tx_expiry=int(sql('SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint'))+4900
        txargs=args(account=50,request=50,reservation=500,expiry=tx_expiry)
        sql('BEGIN; SELECT i_mortal_market_requests_v1.reserve('+txargs+'); ROLLBACK;','fixture_runtime')
        check('rolled_back_reservation_absent',sql('SELECT count(*) FROM i_mortal_market_requests_v1.requests WHERE account_ref=decode(lpad(to_hex(50),64,\'0\'),\'hex\')')=='0')
        check('uncommitted_reserve_is_not_a_replay_tombstone',bool(reserve(account=50,request=50,reservation=500,expiry=tx_expiry)))
        sql('BEGIN; SELECT i_mortal_market_requests_v1.record_outcome('+txargs+",'observed'); ROLLBACK;",'fixture_runtime')
        check('rolled_back_outcome_remains_reserved',sql("SELECT state FROM i_mortal_market_requests_v1.requests WHERE reservation_id=decode(lpad(to_hex(500),32,'0'),'hex')")=='reserved')
        check('uncertain_outcome_is_terminal',outcome(account=50,request=50,reservation=500,expiry=tx_expiry,state='uncertain')=='t')
        check('uncertain_cannot_be_replaced',outcome(account=50,request=50,reservation=500,expiry=tx_expiry)=='f')
        discarded=args(account=51,request=51,reservation=510,expiry=tx_expiry)
        # Deliberately discard the client result; independently observe commit.
        r=run([BIN/'psql','-X','-w','-qAt','-v','ON_ERROR_STOP=1','-U','fixture_runtime'],
              input=('BEGIN; SELECT i_mortal_market_requests_v1.reserve('+discarded+'); COMMIT;').encode(),
              stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        check('discarded_client_result_transaction_committed',r.returncode==0 and sql("SELECT count(*) FROM i_mortal_market_requests_v1.requests WHERE reservation_id=decode(lpad(to_hex(510),32,'0'),'hex')")=='1')
        check('discarded_commit_result_retry_denied',not reserve(account=51,request=51,reservation=511))
        check('concurrent_outcome_fixture_reserved',bool(reserve(account=52,request=52,reservation=520,expiry=tx_expiry)))
        with ThreadPoolExecutor(max_workers=8) as pool:
            updates=list(pool.map(lambda i:outcome(account=52,request=52,reservation=520,expiry=tx_expiry,state='observed' if i%2 else 'uncertain'),range(8)))
        check('eight_concurrent_outcomes_exactly_one_winner',updates.count('t')==1 and updates.count('f')==7)
        check('concurrent_outcome_stored_terminal',sql("SELECT state FROM i_mortal_market_requests_v1.requests WHERE reservation_id=decode(lpad(to_hex(520),32,'0'),'hex')") in ('observed','uncertain'))
        for isolation in ('REPEATABLE READ','SERIALIZABLE'):
            result=sql('BEGIN ISOLATION LEVEL '+isolation+'; SELECT encode(i_mortal_market_requests_v1.reserve('+args(account=53,request=53,reservation=530,expiry=tx_expiry)+"),'hex'); COMMIT;",'fixture_runtime')
            check('unsupported_isolation_'+isolation.lower().replace(' ','_')+'_denied',not result)
        check('unsupported_isolation_created_no_row',sql("SELECT count(*) FROM i_mortal_market_requests_v1.requests WHERE reservation_id=decode(lpad(to_hex(530),32,'0'),'hex')")=='0')
        sql('UPDATE i_mortal_market_requests_v1.limits SET maximum_account_records=2')
        with ThreadPoolExecutor(max_workers=8) as pool:
            capped=list(pool.map(lambda i:reserve(account=60,request=600+i,reservation=600+i),range(8)))
        check('concurrent_account_cap_exactly_two',sum(bool(v) for v in capped)==2)
        count=int(sql('SELECT count(*) FROM i_mortal_market_requests_v1.requests'))
        sql('UPDATE i_mortal_market_requests_v1.limits SET maximum_records='+str(count+3))
        with ThreadPoolExecutor(max_workers=8) as pool:
            capped=list(pool.map(lambda i:reserve(account=70+i,request=700+i,reservation=700+i),range(8)))
        check('concurrent_global_cap_exactly_three',sum(bool(v) for v in capped)==3)
        check('global_cap_actual_row_count',int(sql('SELECT count(*) FROM i_mortal_market_requests_v1.requests'))==count+3)
        stop();start()
        check('global_cap_survives_crash_restart',not reserve(account=80,request=800,reservation=800))
        check('uncertain_tombstone_survives_restart',sql("SELECT state FROM i_mortal_market_requests_v1.requests WHERE reservation_id=decode(lpad(to_hex(500),32,'0'),'hex')")=='uncertain')
        # Execute reviewed diagnostic sources, but do not produce native approval.
        inventory_hashes={}
        for name in ('constraint','role','acl','function'):
            path=SOURCE.with_name('I_Mortal-market-'+name+'-inventory-v1.sql')
            wire=path.read_bytes();inventory_hashes[path.relative_to(ROOT).as_posix()]=hashlib.sha256(wire).hexdigest()
            query=wire.decode().strip().removesuffix(';')
            observed=json.loads(sql('SELECT COALESCE(json_agg(row_to_json(inv)),\'[]\'::json) FROM (\n'+query+'\n) AS inv','fixture_runtime'))
            if name=='constraint':
                valid=[r['table_name'] for r in observed]==['limits','requests'] and all(not r['parents'] and not r['children'] for r in observed)
            elif name=='role':
                value=observed[0]['role_inventory'] if len(observed)==1 else {}
                valid=value.get('schema',{}).get('owner')=='fixture_owner' and value.get('memberships')==[] and len(value.get('roles',[]))==3
            elif name=='acl':
                valid=bool(observed) and any(r['kind']=='f' and r['grantee_name']=='fixture_runtime' and r['privilege_type']=='EXECUTE' for r in observed)
            else:
                valid=sorted(r['function_name'] for r in observed)==['record_outcome','reserve'] and all(r['owner_name']=='fixture_owner' and r['prosecdef'] and r['exact_catalog_search_path_only'] and len(r['definition_sha256'])==64 for r in observed)
            check('actual_'+name+'_inventory_query',valid)
        # Separate synthetic database/transactions, not independent restore proof.
        command_source=SOURCE.with_name('I_Mortal-market-commands-v1.sql')
        command_sha=hashlib.sha256(command_source.read_bytes()).hexdigest()
        sql('CREATE DATABASE fixture_commands')
        def command_sql(text,role='fixture_admin',ok=True):return sql(text,role,ok,'fixture_commands')
        command_sql(command_source.read_text(),ok=False)
        check('command_admin_migration_rejected',command_sql("SELECT to_regnamespace('i_mortal_market_commands_v1') IS NULL")=='t')
        sql('CREATE ROLE fixture_command_owner NOLOGIN NOINHERIT')
        command_sql('GRANT CREATE ON DATABASE fixture_commands TO fixture_command_owner')
        command_sql('SET ROLE fixture_command_owner;'+command_source.read_text())
        command_sql('GRANT USAGE ON SCHEMA i_mortal_market_commands_v1 TO fixture_runtime; GRANT EXECUTE ON FUNCTION i_mortal_market_commands_v1.consume(bytea,bytea,bytea,bytea,bytea) TO fixture_runtime')
        def consume(workload=900,command=900,digest=9,account=1,epoch=2):
            params=','.join(f"decode('{n:0{size*2}x}','hex')" for n,size in [(workload,32),(command,16),(digest,32),(account,32),(epoch,32)])
            return command_sql('SELECT i_mortal_market_commands_v1.consume('+params+')','fixture_runtime')
        command_sql('SELECT * FROM i_mortal_market_commands_v1.consumed','fixture_runtime',False)
        passed.append('command_direct_read_denied')
        command_sql("SELECT i_mortal_market_commands_v1.consume(NULL,NULL,NULL,NULL,NULL)",'fixture_outsider',False)
        passed.append('command_outsider_execute_denied')
        check('command_consumed_once',consume()=='t')
        check('command_duplicate_denied',consume()=='f')
        check('command_account_digest_epoch_cannot_reset',consume(account=8,digest=7,epoch=6)=='f')
        check('independent_workload_same_command_allowed',consume(workload=901)=='t')
        check('zero_command_denied',consume(command=0)=='f')
        with ThreadPoolExecutor(max_workers=8) as pool:
            burns=list(pool.map(lambda i:consume(workload=910,command=910,digest=i+1),range(8)))
        check('eight_concurrent_command_consumes_one_winner',burns.count('t')==1 and burns.count('f')==7)
        for roleflag in ('LOGIN','SUPERUSER','INHERIT','BYPASSRLS','CREATEROLE','CREATEDB','REPLICATION'):
            sql('ALTER ROLE fixture_command_owner '+roleflag)
            try:check('command_owner_'+roleflag.lower()+'_drift_denied',consume(command=920)=='f')
            finally:sql('ALTER ROLE fixture_command_owner NO'+roleflag)
        check('command_safe_owner_restored',consume(command=920)=='t')
        stop();start()
        check('command_burn_survives_crash_restart',consume(command=920)=='f')
        # A rolled-back journal transaction cannot undo a committed command burn.
        changed=sql('BEGIN; SELECT i_mortal_market_requests_v1.record_outcome('+args(account=51,request=51,reservation=510,expiry=tx_expiry)+",'observed'); ROLLBACK;",'fixture_runtime')
        check('journal_rollback_does_not_unburn_command',changed=='t' and consume(command=920)=='f' and sql("SELECT state FROM i_mortal_market_requests_v1.requests WHERE reservation_id=decode(lpad(to_hex(510),32,'0'),'hex')")=='reserved')
        # Real SQL + source receiver/consumer composition, synthetic authority only.
        # This deliberately does NOT qualify a native catalog/identity/TLS service.
        sys.path.insert(0,str(ROOT/'components/analysis-worker-containment'))
        from market_command_mapping import map_command_call
        from market_database_mapping import map_database_call
        from market_journal_backend import CommandLedgerConsumer
        from market_journal_receiver import MarketJournalReceiver,JournalPeerBinding,CommittedJournalResult
        sql('UPDATE i_mortal_market_requests_v1.limits SET maximum_records=10000,maximum_account_records=1000')
        async def pipeline():
            peer=object();state=dict(allowed=True,revoke_after_burn=False,burns=0,backends=0,verifies=0)
            journal_epoch='1'*64;store_ref='2'*64;command_epoch='3'*64;workload='4'*64
            approved=set()
            def encode(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
            def literals(call):return ','.join("decode('"+value.hex()+"','hex')" if type(value) is bytes else str(value) if type(value) is int else "'"+value+"'" for value in call.parameters)
            async def auth(native_peer,op):
                if native_peer is not peer or op.digest not in approved:raise ValueError('SYNTHETIC_SCOPE_REQUIRED')
                return JournalPeerBinding(op.account_ref,op.epoch_ref,op.catalog_ref,op.store_epoch,workload,op.request_id,op.request_digest,op.operation)
            async def authority(native_peer,binding,op):return native_peer is peer and state['allowed'] and op.digest in approved
            async def burn(native_peer,binding,op,call,current):
                await current()
                derived=map_command_call(binding,op,store_epoch=journal_epoch)
                if call!=derived:raise ValueError('EXACT_FIXED_CALL_REQUIRED')
                result=await asyncio.to_thread(command_sql,'SELECT i_mortal_market_commands_v1.consume('+literals(derived)+')','fixture_runtime')
                if result!='t':raise ValueError('COMMAND_ALREADY_SPENT_OR_DENIED')
                state['burns']+=1
                if state['revoke_after_burn']:state['allowed']=False
                return encode(dict(protocol='imortal-market-command-result-v1',operation_digest=op.digest,workload_ref=workload,command_id=op.command_id,account_ref=op.account_ref,journal_store_epoch=journal_epoch,command_store_ref=store_ref,command_store_epoch=command_epoch,committed=True,affected=1))
            async def verify(native_peer,binding,op,call,wire,actual_store,actual_epoch,current):
                await current();state['verifies']+=1
                # Independent local observation of commit, NOT native attestation.
                names=('workload_ref','command_id','operation_digest','account_ref','store_epoch')
                where=' AND '.join(name+"=decode('"+value.hex()+"','hex')" for name,value in zip(names,call.parameters))
                count=await asyncio.to_thread(command_sql,'SELECT count(*) FROM i_mortal_market_commands_v1.consumed WHERE '+where)
                return native_peer is peer and actual_store==store_ref and actual_epoch==command_epoch and count=='1'
            consumer=CommandLedgerConsumer(consume_native=burn,verify_native=verify,store_epoch=journal_epoch,command_store_ref=store_ref,command_store_epoch=command_epoch)
            async def backend(native_peer,binding,op,current):
                await current();state['backends']+=1;call=map_database_call(op,store_epoch=journal_epoch)
                invocation=call.function_signature.split('(')[0]+'('+literals(call)+')'
                statement='SELECT encode('+invocation+",'hex')" if op.operation=='reserve' else 'SELECT '+invocation
                value=await asyncio.to_thread(sql,statement,'fixture_runtime')
                await current()
                affected=int(value==op.reservation_id if op.operation=='reserve' else value=='t')
                return CommittedJournalResult(op.digest,journal_epoch,op.reservation_id,True,affected)
            receiver=MarketJournalReceiver(authenticate=auth,current=authority,consume_command=consumer.consume_command,reserve_committed=backend,outcome_committed=backend,store_epoch=journal_epoch)
            expires=int(time.time()*1000)+4900
            packet=dict(protocol='imortal-market-journal-operation-v1',operation='reserve',account_ref='a'*64,epoch_ref='b'*64,catalog_ref='c'*64,request_id='a'*32,request_digest='d'*64,reservation_id='b'*32,expires_ms=expires,command_id='c'*32,store_epoch=journal_epoch)
            async def send(value):
                wire=encode(value);approved.add(hashlib.sha256(wire).hexdigest())
                return await receiver.exchange_once(peer,wire)
            response=json.loads(await send(packet))
            check('real_sql_receiver_consumer_reserve_pipeline',response['committed'] is True and state['burns']==1 and state['backends']==1 and state['verifies']==1)
            try:await send(packet)
            except ValueError:pass
            else:raise AssertionError('PIPELINE_COMMAND_REPLAY_ACCEPTED')
            check('real_sql_pipeline_same_command_no_second_backend',state['backends']==1 and state['burns']==1)
            try:await send({**packet,'command_id':'d'*32})
            except ValueError:pass
            else:raise AssertionError('PIPELINE_REQUEST_REPLAY_ACCEPTED')
            check('real_sql_pipeline_backend_denial_keeps_command_spent',state['backends']==2 and state['burns']==2)
            try:await send({**packet,'command_id':'d'*32})
            except ValueError:pass
            else:raise AssertionError('PIPELINE_FAILED_COMMAND_RETRIED')
            check('real_sql_pipeline_failed_request_retry_no_backend',state['backends']==2)
            response=json.loads(await send({**packet,'operation':'record-outcome','outcome':'uncertain','command_id':'e'*32}))
            check('real_sql_pipeline_terminal_uncertain_outcome',response['committed'] is True and state['backends']==3)
            state['revoke_after_burn']=True
            try:await send({**packet,'request_id':'f'*32,'reservation_id':'f'*32,'command_id':'f'*32})
            except ValueError:pass
            else:raise AssertionError('PIPELINE_POST_BURN_REVOCATION_ACCEPTED')
            check('real_sql_pipeline_post_burn_revocation_no_backend',state['burns']==4 and state['backends']==3)
            state['allowed']=True;state['revoke_after_burn']=False
            try:await send({**packet,'request_id':'f'*32,'reservation_id':'f'*32,'command_id':'f'*32})
            except ValueError:pass
            else:raise AssertionError('PIPELINE_REVOKED_COMMAND_REUSED')
            check('real_sql_pipeline_revoked_command_remains_spent',state['burns']==4 and state['backends']==3)
            check('real_sql_pipeline_no_pending_tasks',not receiver._pending and not consumer._pending)
        asyncio.run(pipeline())
        for label,command in [('insert','INSERT INTO i_mortal_market_commands_v1.consumed DEFAULT VALUES'),('update','UPDATE i_mortal_market_commands_v1.consumed SET account_ref=account_ref'),('delete','DELETE FROM i_mortal_market_commands_v1.consumed')]:
            command_sql(command,'fixture_runtime',False);passed.append('command_direct_'+label+'_denied')
        count=int(command_sql('SELECT count(*) FROM i_mortal_market_commands_v1.consumed'))
        values=["decode(repeat('01',32),'hex')","decode(repeat('02',16),'hex')","decode(repeat('03',32),'hex')","decode(repeat('04',32),'hex')","decode(repeat('05',32),'hex')"]
        for index,(name,size) in enumerate([('workload',32),('command',16),('digest',32),('account',32),('epoch',32)]):
            for label,bad in [('null','NULL'),('empty',"decode('','hex')"),('short',f"decode(repeat('01',{size-1}),'hex')"),('long',f"decode(repeat('01',{size+1}),'hex')")]:
                bad_values=values.copy();bad_values[index]=bad
                check('command_'+name+'_'+label+'_denied',command_sql('SELECT i_mortal_market_commands_v1.consume('+','.join(bad_values)+')','fixture_runtime')=='f')
        check('invalid_command_inputs_created_no_rows',int(command_sql('SELECT count(*) FROM i_mortal_market_commands_v1.consumed'))==count)
        for isolation in ('REPEATABLE READ','SERIALIZABLE'):
            check('command_'+isolation.lower().replace(' ','_')+'_denied',command_sql('BEGIN ISOLATION LEVEL '+isolation+'; SELECT i_mortal_market_commands_v1.consume('+','.join(values)+'); COMMIT;','fixture_runtime')=='f')
        check('unsupported_command_isolation_created_no_rows',int(command_sql('SELECT count(*) FROM i_mortal_market_commands_v1.consumed'))==count)
        sql('CREATE ROLE fixture_command_parent NOLOGIN; GRANT fixture_command_parent TO fixture_command_owner')
        try:check('command_owner_membership_denied',consume(command=930)=='f')
        finally:sql('REVOKE fixture_command_parent FROM fixture_command_owner')
        command_sql('ALTER DATABASE fixture_commands OWNER TO fixture_command_owner')
        try:check('command_owner_database_ownership_denied',consume(command=930)=='f')
        finally:command_sql('ALTER DATABASE fixture_commands OWNER TO fixture_admin')
        check('uncommitted_command_can_return_true_without_being_durable',command_sql('BEGIN; SELECT i_mortal_market_commands_v1.consume('+','.join(values)+'); ROLLBACK;','fixture_runtime')=='t' and int(command_sql('SELECT count(*) FROM i_mortal_market_commands_v1.consumed'))==count)
        check('rolled_back_command_has_no_consumed_tombstone',command_sql('SELECT i_mortal_market_commands_v1.consume('+','.join(values)+')','fixture_runtime')=='t')
        command_sql('UPDATE i_mortal_market_commands_v1.limits SET maximum_workload_records=2')
        with ThreadPoolExecutor(max_workers=8) as pool:
            capped=list(pool.map(lambda i:consume(workload=950,command=950+i),range(8)))
        check('concurrent_command_workload_cap_exactly_two',capped.count('t')==2 and capped.count('f')==6)
        count=int(command_sql('SELECT count(*) FROM i_mortal_market_commands_v1.consumed'))
        command_sql('UPDATE i_mortal_market_commands_v1.limits SET maximum_records='+str(count+3))
        with ThreadPoolExecutor(max_workers=8) as pool:
            capped=list(pool.map(lambda i:consume(workload=960+i,command=960+i),range(8)))
        check('concurrent_command_global_cap_exactly_three',capped.count('t')==3 and capped.count('f')==5)
        check('command_global_cap_actual_row_count',int(command_sql('SELECT count(*) FROM i_mortal_market_commands_v1.consumed'))==count+3)
        stop();start()
        check('command_global_cap_survives_crash_restart',consume(workload=980,command=980)=='f')
        check('command_committed_replay_stays_denied_after_capacity_restart',consume(command=920)=='f')
    except Exception as exc:
        failure=type(exc).__name__+': '+str(exc)
    finally:
        if started:
            try:stop();stopped=True
            except Exception:failure=failure or 'LOCAL_FIXTURE_STOP_FAILED'
        if stopped or not started:shutil.rmtree(work)
        doc={'title':'I_Mortal actual disposable PostgreSQL journal checks','passed_checks':passed,'failure':failure,'server_version':locals().get('version'),'source_sha256':hashlib.sha256(SOURCE.read_bytes()).hexdigest(),'command_source_sha256':locals().get('command_sha'),'independent_restore_domain_accepted':False,'inventory_source_sha256':locals().get('inventory_hashes',{}),'runner_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'private_socket_only':True,'synthetic_only':True,'fixture_stopped':stopped,'fixture_removed':not work.exists(),'production_database_accepted':False,'native_capture_accepted':False,'production_ready':False}
        report.write_text(json.dumps(doc,indent=2)+'\n')
    print(json.dumps({'passed':len(passed),'failure':failure,'fixture_removed':not work.exists()}))
    if failure:raise SystemExit(1)

if __name__=='__main__':main()
