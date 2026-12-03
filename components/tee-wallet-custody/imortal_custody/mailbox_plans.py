"""Anchored, single-claim operator plans; no root issuer or approving bootstrap.

Only signed, still-issued enrollment grants may be staged. The network binding
selects no scope, actor or grant. Claim consumes durable plan state BEFORE root
consumption; interruption requires inspection and a fresh independently approved
intent, never automatic replay. All retained values are public authorization
metadata, not passwords, password hashes or wallet keys.
"""
from copy import deepcopy
import hashlib
import ssl
import threading
from urllib.parse import urlsplit
from .common import CustodyDenied, digest, hex_digest
from .journal import AuthorizationJournal
from .private_records import RecordScope
from .registration_tee import RegistrationTeeAuthority
from .titan_admission import ProtectedTitanMailboxAdmission
from .titan_authority import ProtectedTitanRootAuthorization, actor_policy_digest, describe


class ProtectedMailboxOperatorPlans:
    def __init__(self, *, journal, root_journal, actors, root_policy, origin,
                 workload_digest, release_digest, channel_spki_digest, peer_authority, clock):
        try:
            if (type(journal) is not AuthorizationJournal or type(root_journal) is not AuthorizationJournal
                    or journal.db is None or root_journal.db is None
                    or journal.stream == root_journal.stream or journal.path.resolve() == root_journal.path.resolve()
                    or not callable(clock) or not callable(getattr(peer_authority, 'is_current', None))):raise ValueError()
            u = urlsplit(origin)
            if (type(origin) is not str or u.scheme != 'https' or not u.hostname or u.username or u.password
                    or u.query or u.fragment or u.path not in ('', '/')
                    or u.port is not None and not 1 <= u.port <= 65535):raise ValueError()
            self.journal, self.root = journal, root_journal
            self.actors, self.policy = deepcopy(actors), hex_digest(root_policy)
            self.actor_policy = actor_policy_digest(self.policy, self.actors)
            self.binding = dict(protocol='imortal-attested-channel-v1', origin=origin, policy_digest=self.policy,
                workload_digest=hex_digest(workload_digest), release_digest=hex_digest(release_digest),
                channel_spki_digest=hex_digest(channel_spki_digest))
            self.peers, self.clock = peer_authority, clock
            self._thread, self._last = threading.get_ident(), -1
            self._objects = (journal, root_journal, peer_authority, clock)
            self._methods = (journal._current, journal._append, root_journal.current, peer_authority.is_current)
            self._pin = digest(dict(actors=self.actors, actor_policy=self.actor_policy, binding=self.binding,
                plan_stream=journal.stream, root_stream=root_journal.stream,
                plan_path=str(journal.path), root_path=str(root_journal.path)))
            self._profile()
        except Exception:raise CustodyDenied('PROTECTED_OPERATOR_PLAN_STORE_REQUIRED') from None

    def _profile(self):
        if (threading.get_ident() != self._thread
                or any(a is not b for a,b in zip((self.journal,self.root,self.peers,self.clock),self._objects))
                or (self.journal._current,self.journal._append,self.root.current,self.peers.is_current) != self._methods
                or digest(dict(actors=self.actors,actor_policy=self.actor_policy,binding=self.binding,
                    plan_stream=self.journal.stream,root_stream=self.root.stream,
                    plan_path=str(self.journal.path),root_path=str(self.root.path))) != self._pin
                or actor_policy_digest(self.policy,self.actors) != self.actor_policy):raise ValueError()

    def _now(self):
        self._profile();now = self.clock()
        if type(now) is not int or not max(0,self._last) <= now < 2**63-120:raise ValueError()
        self._last = now
        return now

    def _state(self, state):
        now = self._now()
        for key, event in state.items():
            if (type(event) is not dict or set(event) != {'request_id','state','profile_digest','peer','plan','challenge','root_receipt','staged_at','claimed_at'}
                    or key != event['request_id'] or event['profile_digest'] != self._pin
                    or event.get('challenge',{}).get('request_id') != key
                    or event['state'] not in ('operator-mail-plan-pending','operator-mail-plan-claimed')
                    or type(event['staged_at']) is not int or not 0 <= event['staged_at'] <= now
                    or (event['state'] == 'operator-mail-plan-pending' and event['claimed_at'] is not None)
                    or (event['state'] == 'operator-mail-plan-claimed' and
                        (type(event['claimed_at']) is not int or not event['staged_at'] <= event['claimed_at'] <= now))):raise ValueError()
            hex_digest(key);hex_digest(event['peer'])

    def _issued(self, *, authority, plan, challenge, root_receipt, peer):
        self._profile()
        if (type(authority) is not RegistrationTeeAuthority or authority.journal is not self.root
                or authority.policy != self.policy or authority._operation is not None
                or authority._verifier.image != self.binding['workload_digest']
                or authority._verifier.channel != self.binding['channel_spki_digest']):raise ValueError()
        authority._assert_profile()
        if type(plan) is not dict or set(plan) != {'protocol','request','scope','action','intent_ref','actor_policy_digest','admission_digest'}:raise ValueError()
        expected = describe(request=plan['request'],scope=RecordScope(**plan['scope']),action='enroll',
            intent_ref=plan['intent_ref'],actor_policy=self.actor_policy)
        if plan != expected:raise ValueError()  # Release/revoke/reconciliation never accept secret input.
        if (type(challenge) is not dict or set(challenge) != {'scope','request_id','nonce','issued_at','expires_at'}
                or type(challenge['scope']) is not dict
                or set(challenge['scope']) != {'subject','operation','resource_digest','workload_digest','policy_digest','policy_revision','grant_revision'}):raise ValueError()
        scope = challenge['scope'];subject = scope['subject']
        if (scope['operation'] != 'record.write' or scope['resource_digest'] != digest(plan)
                or scope['policy_digest'] != self.policy or scope['workload_digest'] != self.binding['workload_digest']
                or type(subject) is not dict or set(subject) != {'account_ref','device_ref','session_ref','grant_ref'}
                or digest(subject) != self.actors['enroll']
                or any(type(scope[k]) is not int or scope[k] < 1 for k in ('policy_revision','grant_revision'))):raise ValueError()
        for value in (*subject.values(),challenge['request_id'],challenge['nonce'],peer):hex_digest(value)
        now = self._now()
        if (any(type(challenge[k]) is not int for k in ('issued_at','expires_at'))
                or not 0 <= challenge['issued_at'] <= now < challenge['expires_at'] <= challenge['issued_at']+120):raise ValueError()
        row = self.root.current(challenge['request_id'])
        if (type(row) is not dict or row.get('state') != 'issued' or row.get('request_digest') != digest(scope)
                or any(row.get(k) != challenge[k] for k in ('nonce','issued_at','expires_at'))):raise ValueError()
        if self.peers.is_current(peer,deepcopy(subject),now) is not True:raise ValueError()
        authority._check(deepcopy(challenge))  # Real SNP/workload/channel verification, never a pass flag.
        expected_receipt = dict(protocol='imortal-root-operation-commit-v1',request_id=row['request_id'],
            request_digest=row['request_digest'],nonce=row['nonce'],policy_digest=self.policy,
            workload_digest=scope['workload_digest'],policy_revision=scope['policy_revision'])
        verified = authority._authority.root.verify(deepcopy(root_receipt),expected_receipt,now=authority._now(),issued_at=row['issued_at'])
        after = self._now()
        if (verified.get('grant_revision') != scope['grant_revision'] or type(verified.get('expires_at')) is not int
                or not now <= after < min(challenge['expires_at'],verified['expires_at'])
                or self.root.current(challenge['request_id']) != row
                or self.peers.is_current(peer,deepcopy(subject),after) is not True):raise ValueError()
        if not after <= self._now() < min(challenge['expires_at'],verified['expires_at']):raise ValueError()
        self._profile();authority._assert_profile()
        return True

    def publish(self, *, authority, plan, challenge, root_receipt, peer_certificate_sha256):
        """Internal pre-enrollment operation; never called with unapproved client plans."""
        try:
            plan,challenge,root_receipt = deepcopy((plan,challenge,root_receipt))
            peer = hex_digest(peer_certificate_sha256)
            def current():
                return self._issued(authority=authority,plan=plan,challenge=challenge,root_receipt=root_receipt,peer=peer)
            current();now = self._now();slot = challenge['request_id']
            event = dict(request_id=slot,state='operator-mail-plan-pending',profile_digest=self._pin,peer=peer,
                plan=plan,challenge=challenge,root_receipt=root_receipt,staged_at=now,claimed_at=None)
            def make(state):
                self._state(state);current();time = self._now()
                if slot in state or any(e['plan']['intent_ref'] == plan['intent_ref'] for e in state.values()):raise ValueError()
                pending = [e for e in state.values() if e['state'] == 'operator-mail-plan-pending' and time < e['challenge']['expires_at']]
                if len(pending) >= 16 or any(e['peer'] == peer for e in pending):raise ValueError()
                return deepcopy(event)
            self.journal._append(make);current()
            return dict(plan_digest=digest(plan),intent_ref=plan['intent_ref'])
        except Exception:raise CustodyDenied('OPERATOR_MAIL_PLAN_PUBLICATION_DENIED_OR_UNCERTAIN') from None

    def _connection(self, connection):
        if (type(connection) is not ssl.SSLSocket or not connection.server_side or connection.version() != 'TLSv1.3'
                or connection.context.protocol != ssl.PROTOCOL_TLS_SERVER
                or connection.context.verify_mode != ssl.CERT_REQUIRED
                or connection.context.minimum_version < ssl.TLSVersion.TLSv1_3):raise ValueError()
        cert = connection.getpeercert(binary_form=True)
        if type(cert) is not bytes or not cert:raise ValueError()
        return hashlib.sha256(cert).hexdigest()

    def claim(self, *, connection, binding, authority, admission):
        """Same-worker factory helper. Returns exact typed root; never secret data."""
        root = None
        try:
            self._profile();binding = deepcopy(binding)
            if (type(binding) is not dict or set(binding) != set(self.binding)|{'nonce'}
                    or {k:binding[k] for k in self.binding} != self.binding):raise ValueError()
            hex_digest(binding['nonce']);peer = self._connection(connection)
            if (type(admission) is not ProtectedTitanMailboxAdmission or admission.root is not self.root
                    or any(j.stream == self.journal.stream or j.path.resolve() == self.journal.path.resolve()
                           for j in (admission.records.journal,admission.registry,admission.journal))):raise ValueError()
            def make(state):
                self._state(state);now = self._now()
                candidates = [e for e in state.values() if e['state'] == 'operator-mail-plan-pending'
                    and e['peer'] == peer and now < e['challenge']['expires_at']]
                if len(candidates) != 1:raise ValueError()
                event = candidates[0]
                self._issued(authority=authority,plan=event['plan'],challenge=event['challenge'],root_receipt=event['root_receipt'],peer=peer)
                if self._connection(connection) != peer:raise ValueError()
                return {**deepcopy(event),'state':'operator-mail-plan-claimed','claimed_at':self._now()}
            claimed = self.journal._append(make)  # Durable burn BEFORE root consumption or secret input.
            self._profile()
            root = ProtectedTitanRootAuthorization(authority=authority,actors=deepcopy(self.actors),actor_policy=self.actor_policy,
                plan=deepcopy(claimed['plan']),challenge=deepcopy(claimed['challenge']),
                root_receipt=deepcopy(claimed['root_receipt']),admission=admission)
            if (self._connection(connection) != peer
                    or self.peers.is_current(peer,deepcopy(root._operation['scope']['subject']),self._now()) is not True):raise ValueError()
            self._profile();root._current()
            return root
        except Exception:
            if root is not None:root.abort()
            raise CustodyDenied('OPERATOR_MAIL_PLAN_CLAIM_DENIED_OR_UNCERTAIN') from None
