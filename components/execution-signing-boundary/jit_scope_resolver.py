"""I_Mortal public dual-signed scope evidence client, not a capability issuer.

Trusted native composition must enroll two independent authority keys/epochs,
fixed authenticated bounded IPC, trusted clocks and the client binding. Services
must independently resolve facts, never sign an echo of caller assertions.
Returned PUBLIC evidence must be verified again by native admission; neither
constructing this class nor receiving evidence authorizes signing or key access.
No listener, URL, credential, file, shell, signer or accepting default is supplied.
"""
from dataclasses import dataclass
import hashlib
import math
import secrets
import threading

from imortal_custody.common import CustodyDenied, canonical, strict_json
from imortal_custody.treasury_jit_intent import parse_public_signing_intent
from imortal_custody.treasury_jit_native_wire import encode_public_native_jit_request
from public_verification import _public, _signature


@dataclass(frozen=True, slots=True)
class PublicJitScopeEvidence:
    request: bytes
    receipt: bytes
    native_scope: bytes


def check_public_scope_query(raw, *, expected_intent, expected_context_manifest,
                             expected_client_binding_digest, scope_epoch,
                             trust_epoch, minimum_revision, current_revision, now):
    """Public shape/binding check ONLY; success returns None, never authority.

    Authority composition must independently resolve every expected argument
    from enrolled current state, not extract it from this query. No signature,
    nonce consumption, current-trust proof or native admission is supplied here.
    """
    try:
        if (type(raw) is not bytes or not 1 <= len(raw) <= 4096
                or any(type(v) is not int or not 1 <= v < 2**63
                       for v in (scope_epoch, trust_epoch, minimum_revision, current_revision))
                or minimum_revision > current_revision):
            raise ValueError()
        for digest in (expected_context_manifest, expected_client_binding_digest):
            if (type(digest) is not str or len(digest) != 64 or digest == '0'*64
                    or any(c not in '0123456789abcdef' for c in digest)):
                raise ValueError()
        intent = parse_public_signing_intent(expected_intent, now=now)
        frame = encode_public_native_jit_request(intent.canonical, now=now)
        query = strict_json(raw)
        fields = {'protocol', 'nonce', 'client_binding_digest', 'scope_epoch',
                  'trust_epoch', 'minimum_revision', 'intent_digest',
                  'native_scope', 'context_manifest'}
        if type(query) is not dict or set(query) != fields or canonical(query) != raw:
            raise ValueError()
        for name in ('protocol', 'nonce', 'client_binding_digest', 'intent_digest',
                     'native_scope', 'context_manifest'):
            if type(query[name]) is not str:
                raise ValueError()
        nonce = query['nonce']
        if (len(nonce) != 64 or nonce == '0'*64
                or any(c not in '0123456789abcdef' for c in nonce)
                or any(type(query[n]) is not int for n in
                       ('scope_epoch', 'trust_epoch', 'minimum_revision'))):
            raise ValueError()
        if (query['protocol'] != 'imortal-jit-scope-query-v1'
                or query['client_binding_digest'] != expected_client_binding_digest
                or query['context_manifest'] != expected_context_manifest
                or query['scope_epoch'] != scope_epoch or query['trust_epoch'] != trust_epoch
                or not minimum_revision <= query['minimum_revision'] <= current_revision
                or query['intent_digest'] != intent.digest()
                or query['native_scope'] != frame.hex()):
            raise ValueError()
    except Exception:
        raise CustodyDenied('JIT_SCOPE_QUERY_BINDING_DENIED') from None


def prepare_public_scope_payload(raw, *, expected_intent, expected_context_manifest,
                                 expected_client_binding_digest, scope_epoch,
                                 trust_epoch, minimum_revision, current_revision, now):
    """Unsigned PUBLIC candidate only; no signer, approval or usable capability.

    Both authorities must independently approve this exact payload using current
    enrolled state and accepted JIT sign-only hardware. A caller must not treat
    this constructor as a current-trust check or a durable one-use reservation.
    """
    try:
        check_public_scope_query(raw, expected_intent=expected_intent,
            expected_context_manifest=expected_context_manifest,
            expected_client_binding_digest=expected_client_binding_digest,
            scope_epoch=scope_epoch, trust_epoch=trust_epoch,
            minimum_revision=minimum_revision, current_revision=current_revision, now=now)
        intent = parse_public_signing_intent(expected_intent, now=now)
        expiry = strict_json(intent.canonical)['expiry']
        frame = encode_public_native_jit_request(intent.canonical, now=now)
        return canonical(dict(protocol='imortal-jit-scope-evidence-v1',
            request_digest=hashlib.sha256(raw).hexdigest(), scope_epoch=scope_epoch,
            trust_epoch=trust_epoch, revision=current_revision, issued_at=now,
            expires_at=min(now+15, expiry), native_scope=frame.hex(),
            context_manifest=expected_context_manifest))
    except Exception:
        raise CustodyDenied('JIT_SCOPE_PUBLIC_PAYLOAD_DENIED') from None


def check_public_scope_payload(proposal, raw, *, expected_intent,
                               expected_context_manifest, expected_client_binding_digest,
                               scope_epoch, trust_epoch, minimum_revision,
                               current_revision, now):
    """Validate unsigned public proposal against independently resolved state.

    Each authority must independently run its current policy/consent/revocation
    and durable one-use checks and accepted JIT hardware signing separately.
    Returning None is not approval, signature verification or native admission.
    """
    try:
        if type(proposal) is not bytes or not 1 <= len(proposal) <= 4096:
            raise ValueError()
        expected = strict_json(prepare_public_scope_payload(raw,
            expected_intent=expected_intent, expected_context_manifest=expected_context_manifest,
            expected_client_binding_digest=expected_client_binding_digest,
            scope_epoch=scope_epoch, trust_epoch=trust_epoch,
            minimum_revision=minimum_revision, current_revision=current_revision, now=now))
        payload = strict_json(proposal)
        if (type(payload) is not dict or set(payload) != set(expected)
                or canonical(payload) != proposal):
            raise ValueError()
        for name in expected:
            if type(payload[name]) is not type(expected[name]):
                raise ValueError()
            if name not in ('issued_at', 'expires_at') and payload[name] != expected[name]:
                raise ValueError()
        intent = strict_json(parse_public_signing_intent(expected_intent, now=now).canonical)
        if (not intent['issued_at'] <= payload['issued_at'] <= now < payload['expires_at'] < 2**63
                or now - payload['issued_at'] > 5
                or not 0 < payload['expires_at'] - payload['issued_at'] <= 15
                or payload['expires_at'] > intent['expiry']):
            raise ValueError()
    except Exception:
        raise CustodyDenied('JIT_SCOPE_PUBLIC_PROPOSAL_DENIED') from None


class SignedJitScopeResolver:
    __slots__ = ('_query',)

    def __init__(self, *, scope_authority_der, trust_authority_der, scope_epoch,
                 trust_epoch, minimum_revision, client_binding_digest, exchange,
                 clock, monotonic):
        try:
            if (type(scope_authority_der) is not bytes or type(trust_authority_der) is not bytes
                    or scope_authority_der == trust_authority_der
                    or any(type(v) is not int or not 1 <= v < 2**63 for v in (scope_epoch, trust_epoch, minimum_revision))
                    or type(client_binding_digest) is not str or len(client_binding_digest) != 64
                    or any(c not in '0123456789abcdef' for c in client_binding_digest)
                    or client_binding_digest == '0'*64
                    or not all(callable(v) for v in (exchange, clock, monotonic))):
                raise ValueError()
            scope_key = _public(scope_authority_der)
            trust_key = _public(trust_authority_der)
            lock = threading.Lock()
            last_now = -1
            last_tick = -1.0
            last_revision = minimum_revision

            def query(raw_intent, context_manifest):
                nonlocal last_now, last_tick, last_revision
                if not lock.acquire(blocking=False):
                    raise CustodyDenied('JIT_SCOPE_EVIDENCE_DENIED_OR_UNCERTAIN')
                try:
                    started = None

                    def _scope_budget():
                        nonlocal started, last_now, last_tick
                        tick = monotonic()
                        now = clock()
                        if (type(tick) not in (int, float) or not math.isfinite(tick)
                                or not 0 <= tick < 2**63 or tick < last_tick
                                or type(now) is not int or not 0 <= now < 2**63 or now < last_now):
                            raise ValueError()
                        if started is None:
                            started = tick
                        if tick - started >= 5:
                            raise ValueError()
                        last_tick, last_now = tick, now
                        return now

                    now = _scope_budget()
                    if (type(context_manifest) is not str or len(context_manifest) != 64
                            or any(c not in '0123456789abcdef' for c in context_manifest)
                            or context_manifest == '0'*64):
                        raise ValueError()
                    intent = parse_public_signing_intent(raw_intent, now=now)
                    intent_times = strict_json(intent.canonical)
                    intent_issued, intent_expiry = intent_times['issued_at'], intent_times['expiry']
                    frame = encode_public_native_jit_request(intent.canonical, now=now)
                    nonce = secrets.token_hex(32)
                    if type(nonce) is not str or len(nonce) != 64 or nonce == '0'*64 or any(c not in '0123456789abcdef' for c in nonce):
                        raise ValueError()
                    request = dict(protocol='imortal-jit-scope-query-v1', nonce=nonce,
                                   client_binding_digest=client_binding_digest,
                                   scope_epoch=scope_epoch, trust_epoch=trust_epoch,
                                   minimum_revision=last_revision, intent_digest=intent.digest(),
                                   native_scope=frame.hex(), context_manifest=context_manifest)
                    wire = canonical(request)
                    if len(wire) > 4096:
                        raise ValueError()
                    # Preparation (including entropy acquisition) consumes the
                    # same deadline. Never send an already expired intent.
                    before_exchange = _scope_budget()
                    parse_public_signing_intent(intent.canonical, now=before_exchange)
                    raw = exchange(wire)
                    now = _scope_budget()
                    if type(raw) is not bytes or not 1 <= len(raw) <= 4096:
                        raise ValueError()
                    envelope = strict_json(raw)
                    if (type(envelope) is not dict
                            or set(envelope) != {'payload', 'scope_signature', 'trust_signature'}
                            or canonical(envelope) != raw):
                        raise ValueError()
                    payload = envelope['payload']
                    fields = {'protocol', 'request_digest', 'scope_epoch', 'trust_epoch', 'revision',
                              'issued_at', 'expires_at', 'native_scope', 'context_manifest'}
                    if type(payload) is not dict or set(payload) != fields:
                        raise ValueError()
                    if any(type(payload[n]) is not str for n in ('protocol', 'request_digest', 'native_scope', 'context_manifest')):
                        raise ValueError()
                    if any(type(payload[n]) is not int for n in ('scope_epoch', 'trust_epoch', 'revision', 'issued_at', 'expires_at')):
                        raise ValueError()
                    if (payload['protocol'] != 'imortal-jit-scope-evidence-v1'
                            or payload['request_digest'] != hashlib.sha256(wire).hexdigest()
                            or payload['scope_epoch'] != scope_epoch or payload['trust_epoch'] != trust_epoch
                            or not last_revision <= payload['revision'] < 2**63
                            or payload['native_scope'] != frame.hex()
                            or payload['context_manifest'] != context_manifest
                            or not intent_issued <= payload['issued_at'] <= now < payload['expires_at'] < 2**63
                            or now - payload['issued_at'] > 5
                            or not 0 < payload['expires_at'] - payload['issued_at'] <= 15
                            or payload['expires_at'] > intent_expiry):
                        raise ValueError()
                    _signature(scope_key, envelope['scope_signature'], b'I-MORTAL:JIT-SCOPE:V1\x00', payload)
                    _signature(trust_key, envelope['trust_signature'], b'I-MORTAL:JIT-SCOPE-TRUST:V1\x00', payload)
                    # A fully authenticated observation must fence rollback even
                    # if final deadline/currentness checks deny this lookup.
                    # Never advance on only one or an invalid signature.
                    last_revision = payload['revision']
                    after = _scope_budget()
                    parse_public_signing_intent(intent.canonical, now=after)
                    if after >= payload['expires_at']:
                        raise ValueError()
                    return PublicJitScopeEvidence(wire, raw, frame)
                except Exception:
                    raise CustodyDenied('JIT_SCOPE_EVIDENCE_DENIED_OR_UNCERTAIN') from None
                finally:
                    lock.release()

            self._query = query
        except Exception:
            raise CustodyDenied('JIT_SCOPE_PROFILE_REQUIRED') from None

    def resolve(self, raw_intent, *, context_manifest):
        return self._query(raw_intent, context_manifest)
