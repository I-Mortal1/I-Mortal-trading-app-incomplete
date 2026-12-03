"""Durable, append-only authorization state with mandatory external CAS anchoring.

An anchor is an independently authenticated, linearizable read/CAS service; a
file/SQLite table in the same VM is NOT a valid production anchor. Any mismatch
or ambiguous anchoring denies. Deliberately no automatic repair/reset/retry.
"""
import os
import secrets
import sqlite3
import stat
from pathlib import Path
from types import MethodType
from .common import CustodyDenied, canonical, digest, hex_digest, strict_json, snapshot_inspection_json, snapshot_public_json

GENESIS = digest({'protocol':'imortal-custody-journal-v1','sequence':0})
_CEX_BINDING_STATES = frozenset({'cex-evidence-staged', 'cex-binding-committed', 'cex-binding-revoked'})
_DELETION_REPLAY_PROTOCOL = 'imortal-account-deletion-replay-v1'
_DELETION_REPLAY_FIELDS = frozenset({
    'protocol', 'state', 'request_id', 'intent_ref', 'authorization_receipt_ref',
    'issued_at', 'expires_at', 'burned_at',
})

def _checkpoint_matches(value,sequence,head):
    # Adapter data is not allowed to execute comparison hooks in this boundary.
    if (type(value) is not dict or any(type(key) is not str for key in value)
            or set(value)!={'sequence','head'} or type(value['sequence']) is not int
            or not 0<=value['sequence']<2**63 or type(value['head']) is not str
            or len(value['head'])!=64 or any(c not in '0123456789abcdef' for c in value['head'])):
        return False
    return value['sequence']==sequence and value['head']==head

def _require_durability(db):
    try:
        if type(db) is not sqlite3.Connection:
            raise ValueError()
        mode=db.execute('PRAGMA journal_mode').fetchone()
        sync=db.execute('PRAGMA synchronous').fetchone()
        if (type(mode) is not tuple or len(mode)!=1 or type(mode[0]) is not str or mode[0]!='wal'
                or type(sync) is not tuple or len(sync)!=1 or type(sync[0]) is not int or sync[0]!=2):
            raise ValueError()
    except Exception:
        raise CustodyDenied('JOURNAL_DURABILITY_CONFIGURATION_UNACCEPTED') from None

def _configure_durability(db):
    try:
        if type(db) is not sqlite3.Connection:raise ValueError()
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('PRAGMA synchronous=FULL')
        _require_durability(db)
    except Exception:
        raise CustodyDenied('JOURNAL_DURABILITY_CONFIGURATION_UNACCEPTED') from None


def _same_anchor_method(actual,pinned):
    return actual is pinned or (type(actual) is MethodType and type(pinned) is MethodType
        and actual.__self__ is pinned.__self__ and actual.__func__ is pinned.__func__)


def _deletion_replay_record(stream, challenge_ref, intent_ref, authorization_receipt_ref,
                            issued_at, expires_at):
    refs = (stream, challenge_ref, intent_ref, authorization_receipt_ref)
    if (any(type(ref) is not str or len(ref) != 64 or ref == '0' * 64
            or any(c not in '0123456789abcdef' for c in ref) for ref in refs)
            or len(set(refs)) != len(refs)
            or type(issued_at) is not int or type(expires_at) is not int
            or not 0 <= issued_at < expires_at < 2**63 or expires_at - issued_at > 60):
        raise CustodyDenied('DELETION_REPLAY_INPUT_INVALID')
    return {'protocol': _DELETION_REPLAY_PROTOCOL, 'state': 'burned',
            'request_id': digest({'protocol': _DELETION_REPLAY_PROTOCOL, 'challenge_ref': challenge_ref}),
            'intent_ref': intent_ref, 'authorization_receipt_ref': authorization_receipt_ref,
            'issued_at': issued_at, 'expires_at': expires_at}


def _require_deletion_replay_rows(rows):
    if any(set(row) != _DELETION_REPLAY_FIELDS or row['protocol'] != _DELETION_REPLAY_PROTOCOL
           or row['state'] != 'burned' or type(row['burned_at']) is not int
           for row in rows.values()):
        raise CustodyDenied('DEDICATED_DELETION_REPLAY_STREAM_REQUIRED')


class AuthorizationJournal:
    def __init__(self,path,*,stream,anchor,bootstrap=False):
        self.path=Path(path)
        self.stream=hex_digest(stream)
        self.anchor=anchor
        try:
            self._anchor_methods=(anchor.read,anchor.compare_and_swap)
            if not all(callable(method) for method in self._anchor_methods):raise ValueError()
        except Exception:raise CustodyDenied('JOURNAL_ANCHOR_BINDING_REQUIRED') from None
        self.db=None
        if os.name!='posix' or not self.path.is_absolute() or self.path.parent.resolve()!=self.path.parent:
            raise CustodyDenied('PRIVATE_JOURNAL_DIRECTORY_REQUIRED')
        parent=self.path.parent.stat()
        if parent.st_uid!=os.getuid() or stat.S_IMODE(parent.st_mode)&0o077:
            raise CustodyDenied('PRIVATE_JOURNAL_DIRECTORY_REQUIRED')
        if self.path.exists() or self.path.is_symlink():
            f=self.path.lstat()
            if not stat.S_ISREG(f.st_mode) or f.st_nlink!=1 or f.st_uid!=os.getuid() or stat.S_IMODE(f.st_mode)&0o077:
                raise CustodyDenied('PRIVATE_JOURNAL_REQUIRED')
        elif not bootstrap:
            raise CustodyDenied('JOURNAL_BOOTSTRAP_REQUIRED')
        # Establish restrictive creation permissions without process-wide umask mutation.
        fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_RDWR|os.O_NOFOLLOW,0o600) if not self.path.exists() else None
        if fd is not None:
            os.close(fd)
        self.db=sqlite3.connect(self.path,isolation_level=None,timeout=5)
        try:
            _configure_durability(self.db)
            if bootstrap:
                self.db.execute('CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY,payload TEXT NOT NULL,head TEXT NOT NULL)')
            self._current()
        except Exception:
            self.close()
            raise

    def _capture_resources(self):
        db,anchor,stream=self.db,self.anchor,self.stream
        pins=self._anchor_methods
        def current():
            if (self.db is not db or self.anchor is not anchor or self.stream is not stream
                    or type(stream)is not str or self._anchor_methods is not pins
                    or type(pins) is not tuple or len(pins)!=2
                    or not _same_anchor_method(anchor.read,pins[0])
                    or not _same_anchor_method(anchor.compare_and_swap,pins[1])):
                raise CustodyDenied('JOURNAL_RESOURCE_BINDING_LOST')
        current()
        return db,anchor,stream,current

    def _current(self):
        previous=GENESIS
        state={}
        sequence=0
        try:
            db,anchor,stream,bound=self._capture_resources()
            read=anchor.read
            for seq,payload,head in db.execute('SELECT seq,payload,head FROM events ORDER BY seq'):
                event=strict_json(payload)
                expected=digest({'stream':stream,'seq':seq,'previous':previous,'event':event})
                if seq!=sequence+1 or head!=expected:
                    raise CustodyDenied('JOURNAL_INTEGRITY_FAILURE')
                state[event['request_id']]=event
                previous=head
                sequence=seq
            try:
                bound();checkpoint=read(stream);bound()
            except Exception:
                raise CustodyDenied('JOURNAL_AUTHORITY_UNAVAILABLE') from None
            if not _checkpoint_matches(checkpoint,sequence,previous):
                raise CustodyDenied('JOURNAL_ANCHOR_MISMATCH')
        except CustodyDenied:
            raise
        except Exception:
            raise CustodyDenied('JOURNAL_AUTHORITY_UNAVAILABLE') from None
        return sequence,previous,state

    def _append(self,make_event):
        committed=False;begun=False
        try:
            db,anchor,stream,bound=self._capture_resources()
            compare_and_swap,read=anchor.compare_and_swap,anchor.read
            if db.in_transaction:
                raise CustodyDenied('JOURNAL_TRANSACTION_ALREADY_ACTIVE')
            _require_durability(db)
            db.execute('BEGIN IMMEDIATE')
            begun=True
            seq,head,state=self._current()
            bound()
            # Detach bounded plain records before canonical serialization. Caller
            # object hooks and later callback mutations cannot change this record.
            # Preserve finite public JSON decimals supported by existing journals.
            event=snapshot_inspection_json(make_event(state))
            if type(event)is not dict or type(event.get('request_id'))is not str:
                raise CustodyDenied('JOURNAL_RECORD_SHAPE_REQUIRED')
            bound()
            if not db.in_transaction:
                raise CustodyDenied('JOURNAL_TRANSACTION_OWNERSHIP_LOST')
            next_head=digest({'stream':stream,'seq':seq+1,'previous':head,'event':event})
            bound()
            db.execute('INSERT INTO events VALUES(?,?,?)',(seq+1,canonical(event).decode(),next_head))
            db.execute('COMMIT')
            committed=True
            # Sign only AFTER the durable record and independent anchor agree.
            try:
                bound()
                if compare_and_swap(stream,{'sequence':seq,'head':head},{'sequence':seq+1,'head':next_head}) is not True:
                    raise ValueError()
                bound()
                checkpoint=read(stream);bound()
                if not _checkpoint_matches(checkpoint,seq+1,next_head):
                    raise ValueError()
            except Exception:
                raise CustodyDenied('JOURNAL_COMMIT_UNCERTAIN') from None
            _require_durability(db);bound()
            return event
        except CustodyDenied:
            if begun and not committed and db.in_transaction:
                db.execute('ROLLBACK')
            raise
        except Exception:
            if begun and not committed and db.in_transaction:
                db.execute('ROLLBACK')
            raise CustodyDenied('JOURNAL_COMMIT_UNCERTAIN') from None

    def issue(self,request_digest,*,now,ttl=120,execution_slot=None):
        hex_digest(request_digest)
        execution_slot=hex_digest(execution_slot or request_digest)
        if type(now) is not int or type(ttl) is not int or not 0<ttl<=120 or not 0<=now<2**63-ttl:
            raise CustodyDenied('INVALID_ISSUANCE')
        def make(state):
            if any(x['request_digest']==request_digest for x in state.values()):
                raise CustodyDenied('REQUEST_ALREADY_ISSUED')
            return {'request_id':secrets.token_hex(32),'request_digest':request_digest,'execution_slot':execution_slot,'nonce':secrets.token_hex(32),'issued_at':now,'expires_at':now+ttl,'state':'issued'}
        return self._append(make)

    def consume(self,request_id,request_digest,*,now):
        hex_digest(request_id);hex_digest(request_digest)
        def make(state):
            e=state.get(request_id)
            if not e or e['state']!='issued' or e['request_digest']!=request_digest or type(now) is not int or not e['issued_at']<=now<e['expires_at']:
                raise CustodyDenied('AUTHORIZATION_NOT_CURRENT')
            if any(other['request_id']!=request_id and other.get('execution_slot')==e['execution_slot'] and other['state'] in ('signing','signed','uncertain') for other in state.values()):
                raise CustodyDenied('EXECUTION_NONCE_ALREADY_RESERVED')
            return {**e,'state':'signing'}
        return self._append(make)

    def finish(self,request_id,*,signature_digest=None):
        hex_digest(request_id)
        if signature_digest is not None:hex_digest(signature_digest)
        def make(state):
            e=state.get(request_id)
            if not e or e['state']!='signing':
                raise CustodyDenied('AUTHORIZATION_NOT_CURRENT')
            return {**e,'state':'signed' if signature_digest else 'uncertain','signature_digest':signature_digest}
        return self._append(make)

    def reserve_authentication_attempt(self,factor_ref,*,now,window=300,maximum=5,global_maximum=100):
        """Dedicated factor stream; every attempt is durably reserved before MAC use.

        Limits come from protected deployment policy, never request parameters.
        This is not login authority. Timestamps moving backwards deny.
        """
        hex_digest(factor_ref)
        if any(type(v)is not int for v in (now,window,maximum,global_maximum)) or now<0 or not 30<=window<=3600 or not 1<=maximum<=10 or not maximum<=global_maximum<=10000:
            raise CustodyDenied('INVALID_AUTHENTICATION_ATTEMPT_POLICY')
        def make(state):
            attempts=[e for e in state.values() if e.get('state')=='authentication-attempt']
            if any(e['issued_at']>now for e in attempts):raise CustodyDenied('AUTHENTICATION_TIME_ROLLBACK')
            recent=[e for e in attempts if now-e['issued_at']<window]
            if len(recent)>=global_maximum or sum(e['factor_ref']==factor_ref for e in recent)>=maximum:
                raise CustodyDenied('AUTHENTICATION_ATTEMPT_LIMIT')
            nonce=secrets.token_hex(32)
            return {'request_id':secrets.token_hex(32),'request_digest':digest({'factor_ref':factor_ref,'nonce':nonce}),
                'nonce':nonce,'factor_ref':factor_ref,'issued_at':now,'state':'authentication-attempt'}
        self._append(make)
        return True

    def burn_account_deletion_challenge(self, *, expected_stream, challenge_ref, intent_ref,
                                        authorization_receipt_ref, issued_at, expires_at, current_time):
        """Store a one-use marker on the dedicated, admitted deletion replay stream.

        The protected caller supplies independently verified authorization and
        current account state. A marker grants no permission to mutate account state.
        """
        expected = _deletion_replay_record(expected_stream, challenge_ref, intent_ref,
                                           authorization_receipt_ref, issued_at, expires_at)
        if not callable(current_time):
            raise CustodyDenied('DELETION_REPLAY_INPUT_INVALID')
        _, _, stream, bound = self._capture_resources()
        if stream != expected_stream:
            raise CustodyDenied('DELETION_REPLAY_INPUT_INVALID')
        slot = expected['request_id']

        def clock():
            try:
                now = current_time()
            except Exception:
                raise CustodyDenied('DELETION_REPLAY_TIME_DENIED') from None
            bound()
            if type(now) is not int or not issued_at <= now < expires_at:
                raise CustodyDenied('DELETION_REPLAY_TIME_DENIED')
            return now

        def make(rows):
            _require_deletion_replay_rows(rows)
            if slot in rows or any(row['intent_ref'] == intent_ref
                                   or row['authorization_receipt_ref'] == authorization_receipt_ref
                                   for row in rows.values()):
                raise CustodyDenied('DELETION_AUTHORIZATION_ALREADY_USED')
            now = clock()
            if any(row['burned_at'] > now for row in rows.values()):
                raise CustodyDenied('DELETION_REPLAY_TIME_DENIED')
            return {**expected, 'burned_at': now}

        event = AuthorizationJournal._append(self, make)
        bound()
        observed = AuthorizationJournal.read_account_deletion_burn(
            self, expected_stream=expected_stream, challenge_ref=challenge_ref, intent_ref=intent_ref,
            authorization_receipt_ref=authorization_receipt_ref, issued_at=issued_at, expires_at=expires_at,
        )
        bound()
        if observed != event or clock() < event['burned_at']:
            raise CustodyDenied('DELETION_REPLAY_READBACK_DENIED')
        return event

    def read_account_deletion_burn(self, *, expected_stream, challenge_ref, intent_ref,
                                   authorization_receipt_ref, issued_at, expires_at):
        """Recover the exact recorded burn, including after expiry. This grants no authority."""
        expected = _deletion_replay_record(expected_stream, challenge_ref, intent_ref,
                                           authorization_receipt_ref, issued_at, expires_at)
        _, _, stream, bound = self._capture_resources()
        if stream != expected_stream:
            raise CustodyDenied('DELETION_REPLAY_INPUT_INVALID')
        _, _, rows = AuthorizationJournal._current(self)
        bound()
        _require_deletion_replay_rows(rows)
        observed = rows.get(expected['request_id'])
        if (observed is not None and issued_at <= observed['burned_at'] < expires_at
                and observed == {**expected, 'burned_at': observed['burned_at']}):
            return observed
        raise CustodyDenied('DELETION_REPLAY_READBACK_DENIED')

    def burn_cex_link_nonce(self, nonce, command_digest, request_digest, *, current_time):
        """Record a one-use nonce in its own anchored journal stream."""
        for value in (nonce, command_digest, request_digest):
            if type(value) is not str or hex_digest(value) == '0' * 64:
                raise CustodyDenied('INVALID_CEX_LINK_NONCE')
        slot = digest({'protocol': 'imortal-cex-link-nonce-v1', 'nonce': nonce})

        def make(state):
            if any(row.get('state') != 'cex-link-nonce-burned'
                   or type(row.get('link_request_digest')) is not str for row in state.values()):
                raise CustodyDenied('DEDICATED_CEX_LINK_STREAM_REQUIRED')
            if slot in state or any(row['link_request_digest'] == request_digest for row in state.values()):
                raise CustodyDenied('CEX_LINK_NONCE_ALREADY_USED')
            now = current_time()
            if type(now) is not int or not 0 <= now < 2**53 or any(
                    row['issued_at'] > now for row in state.values()):
                raise CustodyDenied('INVALID_CEX_LINK_TIME')
            return {'request_id': slot, 'request_digest': command_digest,
                    'issued_at': now, 'link_request_digest': request_digest, 'state': 'cex-link-nonce-burned'}

        return self._append(make)

    def bind_cex_link_callback(self, setup_ref, scope_digest, flow_digest, *, now, expires_at):
        """Store only opaque correlation metadata in a dedicated anchored stream."""
        for value in (setup_ref, scope_digest, flow_digest):
            if type(value) is not str or hex_digest(value) == '0' * 64:
                raise CustodyDenied('INVALID_CEX_LINK_CALLBACK')
        if (type(now) is not int or type(expires_at) is not int
                or not 0 <= now < expires_at < 2**53 or expires_at - now > 600000):
            raise CustodyDenied('INVALID_CEX_LINK_CALLBACK')
        slot = digest({'protocol': 'imortal-cex-link-callback-slot-v1', 'setupRef': setup_ref})

        def make(state):
            if any(row.get('state') not in ('cex-link-callback-pending', 'cex-link-callback-consumed',
                                             'cex-link-callback-completed')
                   or row['issued_at'] > now or type(row.get('flow_digest')) is not str
                   for row in state.values()) or slot in state:
                raise CustodyDenied('INVALID_CEX_LINK_CALLBACK')
            if any(row['flow_digest'] == flow_digest and row['expires_at'] > now
                   and row['state'] != 'cex-link-callback-completed' for row in state.values()):
                raise CustodyDenied('CEX_LINK_SETUP_ALREADY_ACTIVE')
            return {'request_id': slot, 'request_digest': scope_digest, 'flow_digest': flow_digest,
                    'issued_at': now, 'expires_at': expires_at, 'state': 'cex-link-callback-pending'}

        entry = self._append(make)
        if self.current(slot) != entry:
            raise CustodyDenied('INVALID_CEX_LINK_CALLBACK')
        return entry

    def consume_cex_link_callback(self, setup_ref, scope_digest, *, current_time):
        for value in (setup_ref, scope_digest):
            if type(value) is not str or hex_digest(value) == '0' * 64:
                raise CustodyDenied('INVALID_CEX_LINK_CALLBACK')
        slot = digest({'protocol': 'imortal-cex-link-callback-slot-v1', 'setupRef': setup_ref})

        def make(state):
            entry = state.get(slot)
            if (entry is None or entry.get('state') != 'cex-link-callback-pending'
                    or entry.get('request_digest') != scope_digest
                    or any(row.get('state') not in ('cex-link-callback-pending', 'cex-link-callback-consumed',
                                             'cex-link-callback-completed')
                           for row in state.values())):
                raise CustodyDenied('INVALID_CEX_LINK_CALLBACK')
            now = current_time()
            if (type(now) is not int or not entry['issued_at'] <= now < entry['expires_at']
                    or any(row['issued_at'] > now for row in state.values())):
                raise CustodyDenied('INVALID_CEX_LINK_CALLBACK')
            return {**entry, 'issued_at': now, 'state': 'cex-link-callback-consumed'}

        entry = self._append(make)
        if self.current(slot) != entry:
            raise CustodyDenied('INVALID_CEX_LINK_CALLBACK')
        return entry

    def complete_cex_link_callback(self, consumed, binding_digest, *, current_time):
        """Finalize only the exact consumed callback after credential exchange."""
        consumed = snapshot_public_json(consumed)
        if (type(consumed) is not dict or consumed.get('state') != 'cex-link-callback-consumed'
                or type(consumed.get('request_id')) is not str):
            raise CustodyDenied('INVALID_CEX_LINK_CALLBACK')
        slot = hex_digest(consumed['request_id'])
        if type(binding_digest) is not str or hex_digest(binding_digest) == '0' * 64:
            raise CustodyDenied('INVALID_CEX_LINK_CALLBACK')

        def make(state):
            if state.get(slot) != consumed:
                raise CustodyDenied('INVALID_CEX_LINK_CALLBACK')
            now = current_time()
            if (type(now) is not int or not consumed['issued_at'] <= now < consumed['expires_at']
                    or any(row['issued_at'] > now for row in state.values())):
                raise CustodyDenied('INVALID_CEX_LINK_CALLBACK')
            return {**consumed, 'issued_at': now, 'state': 'cex-link-callback-completed',
                    'binding_digest': binding_digest}

        entry = self._append(make)
        if self.current(slot) != entry:
            raise CustodyDenied('INVALID_CEX_LINK_CALLBACK')
        return entry

    def reserve_exchange_nonce(self,credential_ref,request_digest,*,now_ms):
        """Dedicated anchored nonce stream, opaque IDs only; no credential data.

        Each request is permanently burned before returning its nonce. Call only
        behind a current protected request/account authorization. Never reset the
        stream, recover by a local max value, or reuse an ambiguous reservation.
        """
        hex_digest(credential_ref);hex_digest(request_digest)
        if type(now_ms) is not int or not 0 < now_ms < 2**63-1:
            raise CustodyDenied('INVALID_EXCHANGE_NONCE_TIME')
        def make(state):
            values=list(state.values())
            if any(e.get('state')!='exchange-nonce-reserved' for e in values):
                raise CustodyDenied('DEDICATED_EXCHANGE_NONCE_STREAM_REQUIRED')
            if any(e['issued_at']>now_ms for e in values):
                raise CustodyDenied('EXCHANGE_NONCE_TIME_ROLLBACK')
            if any(e['request_digest']==request_digest for e in values):
                raise CustodyDenied('EXCHANGE_NONCE_REQUEST_ALREADY_RESERVED')
            previous=max((e['exchange_nonce'] for e in values if e['credential_ref']==credential_ref),default=0)
            nonce=max(now_ms,previous+1)
            if nonce>=2**63-1:raise CustodyDenied('EXCHANGE_NONCE_EXHAUSTED')
            return {'request_id':secrets.token_hex(32),'request_digest':request_digest,
                    'credential_ref':credential_ref,'issued_at':now_ms,
                    'exchange_nonce':nonce,'state':'exchange-nonce-reserved'}
        return str(self._append(make)['exchange_nonce'])

    def acquire_exchange_lane(self,credential_ref,request_digest,*,now_ms):
        """Dedicated anchored outbound stream; no expiry or automatic takeover."""
        hex_digest(credential_ref);hex_digest(request_digest)
        if type(now_ms) is not int or not 0 < now_ms < 2**63-1:
            raise CustodyDenied('INVALID_OUTBOUND_TIME')
        def make(state):
            values=list(state.values())
            if any(e.get('state') not in ('outbound-held','outbound-completed','outbound-uncertain') for e in values):
                raise CustodyDenied('DEDICATED_OUTBOUND_STREAM_REQUIRED')
            if any(e['issued_at']>now_ms for e in values):raise CustodyDenied('OUTBOUND_TIME_ROLLBACK')
            if any(e['request_digest']==request_digest for e in values):raise CustodyDenied('OUTBOUND_REQUEST_ALREADY_RESERVED')
            if any(e['credential_ref']==credential_ref and e['state'] in ('outbound-held','outbound-uncertain') for e in values):
                raise CustodyDenied('OUTBOUND_CREDENTIAL_BUSY_OR_UNCERTAIN')
            return {'request_id':secrets.token_hex(32),'request_digest':request_digest,
                    'credential_ref':credential_ref,'issued_at':now_ms,'state':'outbound-held'}
        return self._append(make)

    def finish_exchange_lane(self,lane,*,result_digest=None):
        # Validate exact public scalars before comparison or journal admission.
        # Detach the caller's reservation so later mutations cannot change it.
        if (type(lane) is not dict or any(type(key) is not str for key in lane)
                or set(lane)!={'request_id','request_digest','credential_ref','issued_at','state'}
                or type(lane['state']) is not str or lane['state']!='outbound-held'
                or type(lane['issued_at']) is not int or not 0<lane['issued_at']<2**63-1
                or any(type(lane[key]) is not str for key in ('request_id','request_digest','credential_ref'))):
            raise CustodyDenied('INVALID_OUTBOUND_RESERVATION')
        for key in ('request_id','request_digest','credential_ref'):hex_digest(lane[key])
        lane=dict(lane)
        if result_digest is not None:
            if type(result_digest) is not str:raise CustodyDenied('INVALID_OUTBOUND_RESERVATION')
            hex_digest(result_digest)
        def make(state):
            if state.get(lane['request_id'])!=lane:raise CustodyDenied('OUTBOUND_RESERVATION_NOT_CURRENT')
            return {**lane,'state':'outbound-completed' if result_digest is not None else 'outbound-uncertain',
                    'result_digest':result_digest}
        return self._append(make)

    def stage_cex_permission_evidence(self, evidence_digest, evidence, *, current_time):
        evidence = snapshot_public_json(evidence)
        if (type(evidence_digest) is not str or hex_digest(evidence_digest) == '0' * 64
                or type(evidence) is not dict or evidence.get('commandDigest') != evidence_digest
                or not callable(current_time)):
            raise CustodyDenied('INVALID_CEX_BINDING_EVIDENCE')

        def make(state):
            if any(event.get('state') not in _CEX_BINDING_STATES
                   for event in state.values()):
                raise CustodyDenied('DEDICATED_CEX_BINDING_STREAM_REQUIRED')
            if evidence_digest in state:
                raise CustodyDenied('CEX_PERMISSION_EVIDENCE_ALREADY_STAGED')
            now_ms = current_time()
            checked, expires = evidence.get('checkedAt'), evidence.get('expiresAt')
            if (any(type(value) is not int for value in (now_ms, checked, expires))
                    or not 0 <= checked <= now_ms < expires < 2**63 or expires - checked > 120000
                    or evidence.get('verified') is not True):
                raise CustodyDenied('INVALID_CEX_BINDING_EVIDENCE')
            return {'request_id': evidence_digest, 'state': 'cex-evidence-staged',
                    'issued_at': now_ms, 'evidence': evidence}

        return self._append(make)

    def commit_cex_binding(self, *, evidence_digest, command_digest, credential_ref,
                           binding_hash, checked_at, expires_at, current_time, expected_evidence):
        """Consume one permission check and anchor its opaque binding together."""
        for value in (evidence_digest, command_digest, credential_ref, binding_hash):
            if type(value) is not str or hex_digest(value) == '0' * 64:
                raise CustodyDenied('INVALID_CEX_BINDING_COMMIT')
        if (any(type(value) is not int for value in (checked_at, expires_at))
                or not 0 <= checked_at < expires_at < 2**63
                or expires_at - checked_at > 120000 or not callable(current_time)):
            raise CustodyDenied('INVALID_CEX_BINDING_COMMIT')

        expected_evidence = snapshot_public_json(expected_evidence)
        if (type(expected_evidence) is not dict
                or expected_evidence.get('credentialRef') != credential_ref
                or expected_evidence.get('bindingHash') != binding_hash
                or expected_evidence.get('checkedAt') != checked_at
                or expected_evidence.get('expiresAt') != expires_at):
            raise CustodyDenied('INVALID_CEX_BINDING_COMMIT')

        def make(state):
            if any(event.get('state') not in _CEX_BINDING_STATES
                   for event in state.values()):
                raise CustodyDenied('DEDICATED_CEX_BINDING_STREAM_REQUIRED')
            prior = state.get(evidence_digest)
            if prior is not None and prior.get('state') in ('cex-binding-committed', 'cex-binding-revoked'):
                raise CustodyDenied('CEX_PERMISSION_EVIDENCE_ALREADY_CONSUMED')
            if prior is None or prior.get('evidence') != expected_evidence:
                raise CustodyDenied('CEX_PERMISSION_EVIDENCE_NOT_CURRENT')
            now_ms = current_time()
            if type(now_ms) is not int or not checked_at <= now_ms < expires_at:
                raise CustodyDenied('INVALID_CEX_BINDING_COMMIT')
            if any(event['issued_at'] > now_ms for event in state.values()):
                raise CustodyDenied('CEX_BINDING_TIME_ROLLBACK')
            return {'request_id': evidence_digest, 'request_digest': command_digest,
                    'credential_ref': credential_ref, 'binding_hash': binding_hash,
                    'issued_at': now_ms, 'state': 'cex-binding-committed'}

        return self._append(make)

    def revoke_cex_binding(self, *, evidence_digest, credential_ref, binding_hash, current_time):
        """Retire a current exact binding while retaining its replay barrier."""
        for value in (evidence_digest, credential_ref, binding_hash):
            if type(value) is not str or hex_digest(value) == '0' * 64:
                raise CustodyDenied('INVALID_CEX_BINDING_REVOCATION')
        if not callable(current_time):
            raise CustodyDenied('INVALID_CEX_BINDING_REVOCATION')

        def make(state):
            if any(event.get('state') not in _CEX_BINDING_STATES for event in state.values()):
                raise CustodyDenied('DEDICATED_CEX_BINDING_STREAM_REQUIRED')
            prior = state.get(evidence_digest)
            if (prior is None or prior.get('state') != 'cex-binding-committed'
                    or prior.get('credential_ref') != credential_ref or prior.get('binding_hash') != binding_hash):
                raise CustodyDenied('CEX_BINDING_NOT_CURRENT')
            now_ms = current_time()
            if type(now_ms) is not int or not 0 <= now_ms < 2**63:
                raise CustodyDenied('INVALID_CEX_BINDING_REVOCATION')
            if any(event['issued_at'] > now_ms for event in state.values()):
                raise CustodyDenied('CEX_BINDING_TIME_ROLLBACK')
            return {**prior, 'state': 'cex-binding-revoked', 'issued_at': now_ms}

        return self._append(make)

    @staticmethod
    def agent_grant_retirement_slot(account_ref, grant_ref):
        for value in (account_ref, grant_ref):
            if type(value) is not str or hex_digest(value) == '0' * 64:
                raise CustodyDenied('INVALID_AGENT_GRANT_RETIREMENT')
        return digest({'protocol': 'imortal-agent-grant-retirement-v1',
                       'account_ref': account_ref, 'grant_ref': grant_ref})

    def retire_agent_grant(self, *, account_ref, grant_ref, current_time):
        slot = self.agent_grant_retirement_slot(account_ref, grant_ref)
        if not callable(current_time):
            raise CustodyDenied('INVALID_AGENT_GRANT_RETIREMENT')

        def make(state):
            if any(event.get('state') != 'agent-grant-retired' for event in state.values()):
                raise CustodyDenied('DEDICATED_AGENT_RETIREMENT_STREAM_REQUIRED')
            now_ms = current_time()
            if type(now_ms) is not int or not 0 <= now_ms < 2**63:
                raise CustodyDenied('INVALID_AGENT_GRANT_RETIREMENT')
            if any(event['issued_at'] > now_ms for event in state.values()):
                raise CustodyDenied('AGENT_GRANT_RETIREMENT_TIME_ROLLBACK')
            if slot in state:
                raise CustodyDenied('AGENT_GRANT_ALREADY_RETIRED')
            return {'request_id': slot, 'account_ref': account_ref, 'grant_ref': grant_ref,
                    'issued_at': now_ms, 'state': 'agent-grant-retired'}

        return self._append(make)

    def agent_grant_is_retired(self, *, account_ref, grant_ref):
        slot = self.agent_grant_retirement_slot(account_ref, grant_ref)
        _, _, state = self._current()
        if any(event.get('state') != 'agent-grant-retired' for event in state.values()):
            raise CustodyDenied('DEDICATED_AGENT_RETIREMENT_STREAM_REQUIRED')
        return slot in state

    def current(self,request_id):
        hex_digest(request_id)
        return self._current()[2].get(request_id)

    def close(self):
        if self.db is not None:
            self.db.close()
            self.db=None
