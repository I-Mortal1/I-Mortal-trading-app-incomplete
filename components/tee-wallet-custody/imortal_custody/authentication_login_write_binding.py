"""I_Mortal candidate binding for an exact initial-session write plan.

The protected issuer must own all inputs and verify the operation at the
effect boundary. This descriptor cannot consume authority or persist a session.
"""
from dataclasses import dataclass
import hashlib

from .authentication_key_record import validate_authentication_key_record
from .authentication_login_binding import initial_login_proof_message
from .authentication_login_currentness import CheckedInitialLoginCurrentness
from .authentication_login_evidence import CheckedInitialLoginEvidence
from .authentication_login_possession import CheckedInitialLoginProof
from .common import CustodyDenied, canonical, digest, hex_digest, snapshot_public_json


_DOMAIN = b'I-MORTAL:INITIAL-LOGIN:SESSION-WRITE:V1\n'
_BASE_PLAN = frozenset({'protocol', 'session_ref', 'intent_ref', 'state_digest', 'previous_digest'})
_SQL_PLAN = _BASE_PLAN | {'subject_digest', 'scope', 'account_commit_digest', 'account_revision',
                          'policy_digest', 'maximum_sessions'}
_OPERATION = frozenset({'scope', 'request_id', 'nonce', 'issued_at', 'expires_at'})
_SCOPE = frozenset({'subject', 'operation', 'resource_digest', 'workload_digest', 'policy_digest',
                    'policy_revision', 'grant_revision'})


@dataclass(frozen=True, slots=True)
class InitialLoginSessionWriteBinding:
    binding_sha256: str
    plan_sha256: str
    operation_request_id: str
    expires_at: int


def _nonzero_ref(value):
    return type(value) is str and hex_digest(value) != '0' * 64


def describe_initial_login_session_write(*, evidence, key_record, login_challenge,
                                         write_plan, operation_challenge, now):
    """Bind checked login evidence to a fresh, separately scoped write operation."""
    try:
        if (type(evidence) is not CheckedInitialLoginEvidence
                or type(evidence.proof) is not CheckedInitialLoginProof
                or type(evidence.currentness) is not CheckedInitialLoginCurrentness
                or type(now) is not int or not 1 <= now < 2**63):
            raise ValueError()
        record = validate_authentication_key_record(key_record)
        login, plan, operation = snapshot_public_json([login_challenge, write_plan, operation_challenge])
        transcript = hashlib.sha256(initial_login_proof_message(key_record=record, challenge=login, now=now)).hexdigest()
        proof, current = evidence.proof, evidence.currentness
        if (not all(_nonzero_ref(value) for value in (proof.transcript_sha256, current.transcript_sha256,
                    proof.authentication_key_fingerprint, current.request_sha256))
                or transcript != proof.transcript_sha256 or transcript != current.transcript_sha256
                or proof.authentication_key_fingerprint != record['key_fingerprint']
                or type(current.expires_at) is not int or not now < current.expires_at <= login['expires_at']):
            raise ValueError()
        if (type(plan) is not dict or plan.get('protocol') not in
                ('imortal-session-write-v1', 'imortal-sql-session-write-v1')):
            raise ValueError()
        sql_plan = plan['protocol'] == 'imortal-sql-session-write-v1'
        if (set(plan) != (_SQL_PLAN if sql_plan else _BASE_PLAN) or plan['previous_digest'] is not None
                or plan['session_ref'] != login['subject']['session_ref']
                or not all(_nonzero_ref(plan[name]) for name in ('intent_ref', 'state_digest'))
                or (sql_plan and plan['subject_digest'] != digest(login['subject']))):
            raise ValueError()
        if (type(operation) is not dict or set(operation) != _OPERATION
                or not all(_nonzero_ref(operation[name]) for name in ('request_id', 'nonce'))
                or operation['nonce'] == login['nonce']
                or any(type(operation[name]) is not int for name in ('issued_at', 'expires_at'))
                or not 1 <= operation['issued_at'] <= now < operation['expires_at'] < 2**63):
            raise ValueError()
        scope = operation['scope']
        plan_sha256 = digest(plan)
        if (type(scope) is not dict or set(scope) != _SCOPE or scope['operation'] != 'record.write'
                or scope['resource_digest'] != plan_sha256 or scope['subject'] != login['subject']
                or scope['workload_digest'] != login['workload_digest']
                or scope['policy_digest'] != login['policy_digest']
                or any(type(scope[name]) is not int or scope[name] != login[name]
                       for name in ('policy_revision', 'grant_revision'))):
            raise ValueError()
        expires = min(current.expires_at, operation['expires_at'])
        binding = canonical({'transcript_sha256': transcript, 'currentness_request_sha256': current.request_sha256,
                             'plan_sha256': plan_sha256, 'operation_sha256': digest(operation),
                             'expires_at': expires})
        return InitialLoginSessionWriteBinding(hashlib.sha256(_DOMAIN + binding).hexdigest(), plan_sha256,
                                               operation['request_id'], expires)
    except Exception:
        raise CustodyDenied('INITIAL_LOGIN_SESSION_WRITE_BINDING_DENIED') from None
