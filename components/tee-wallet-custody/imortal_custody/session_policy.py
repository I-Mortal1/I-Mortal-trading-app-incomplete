"""Session transitions for an attested issuer, NOT an issuer or authentication proof.

The caller must authenticate current account/device evidence and the stored state,
then atomically persist each transition in an encrypted, rollback-protected store.
Never publish a replacement token before that commit. No wallet keys are used.
"""
from dataclasses import dataclass, replace
import hashlib
import hmac
from .common import CustodyDenied, digest, hex_digest
from .password_inputs import ProtectedPasswordInputs


class ProtectedSessionInputs(ProtectedPasswordInputs):
    """One-use native-channel handles; returned buffers must be wiped by consumers."""
    @staticmethod
    def _validate_payload(action, payload):
        if (action not in {'validate', 'rotate', 'logout'} or type(payload) is not dict
                or set(payload) != {'token'} or type(payload['token']) not in (bytes, bytearray)
                or len(payload['token']) != 32):
            raise CustodyDenied('INVALID_SESSION_INPUT')


def _integer(value, minimum=0):
    if type(value) is not int or not minimum <= value < 2**63:
        raise CustodyDenied('INVALID_SESSION_STATE')
    return value


@dataclass(frozen=True)
class SessionPolicy:
    version: str
    idle_seconds: int
    absolute_seconds: int

    def __post_init__(self):
        hex_digest(self.version)
        if not 1 <= _integer(self.idle_seconds) <= _integer(self.absolute_seconds) <= 31*86400:
            raise CustodyDenied('INVALID_SESSION_POLICY')

    @property
    def fingerprint(self):
        return digest({'version': self.version, 'idle_seconds': self.idle_seconds,
                       'absolute_seconds': self.absolute_seconds})


@dataclass(frozen=True)
class SessionBinding:
    account_ref: str
    device_ref: str
    session_ref: str
    grant_ref: str
    credential_revision: int
    device_revision: int
    authorization_epoch: int

    def __post_init__(self):
        for value in (self.account_ref, self.device_ref, self.session_ref, self.grant_ref):
            hex_digest(value)
        for value in (self.credential_revision, self.device_revision, self.authorization_epoch):
            _integer(value, 1)


@dataclass(frozen=True)
class SessionState:
    binding: SessionBinding
    policy_digest: str
    token_digest: str
    issued_at: int
    touched_at: int
    absolute_expiry: int
    idle_expiry: int
    revision: int
    revoked: bool = False

    def __post_init__(self):
        if type(self.binding) is not SessionBinding or type(self.revoked) is not bool:
            raise CustodyDenied('INVALID_SESSION_STATE')
        hex_digest(self.policy_digest); hex_digest(self.token_digest)
        for value in (self.issued_at, self.touched_at, self.absolute_expiry, self.idle_expiry):
            _integer(value)
        _integer(self.revision, 1)
        if not self.issued_at <= self.touched_at < self.idle_expiry <= self.absolute_expiry:
            raise CustodyDenied('INVALID_SESSION_STATE')


def token_digest(token):
    if type(token) not in (bytes, bytearray) or len(token) != 32:
        raise CustodyDenied('INVALID_SESSION_INPUT')
    return hashlib.sha256(b'imortal-session-token-v1\0' + token).hexdigest()


def create_state(*, binding, policy, token, now):
    """Only call AFTER independently verified login. This grants no authority."""
    _integer(now)
    return SessionState(binding, policy.fingerprint, token_digest(token), now, now,
                        now+policy.absolute_seconds, now+policy.idle_seconds, 1)


def transition(*, state, binding, policy, token, now, action, replacement_token=None):
    """Pure fail-closed transition; caller MUST use compare-and-swap persistence.

    binding must come from CURRENT authenticated sources, not session claims.
    Policy changes, credential changes, revocation epochs and device changes all
    invalidate the old session. No grace interval accepts rotated tokens.
    """
    if type(state) is not SessionState or type(binding) is not SessionBinding or type(policy) is not SessionPolicy:
        raise CustodyDenied('SESSION_NOT_CURRENT')
    _integer(now)
    if (state.revoked or state.binding != binding or state.policy_digest != policy.fingerprint
            or now < state.touched_at or now >= min(state.idle_expiry, state.absolute_expiry)
            or not hmac.compare_digest(state.token_digest, token_digest(token))):
        raise CustodyDenied('SESSION_NOT_CURRENT')
    if action not in {'validate', 'rotate', 'logout'}:
        raise CustodyDenied('INVALID_SESSION_ACTION')
    if action != 'rotate' and replacement_token is not None:
        raise CustodyDenied('INVALID_SESSION_ACTION')
    if action == 'validate':
        return state  # Passive polling never keeps an idle session alive.
    if action == 'logout':
        return replace(state, revoked=True, revision=state.revision+1, touched_at=now)
    replacement = token_digest(replacement_token)
    if hmac.compare_digest(replacement, state.token_digest):
        raise CustodyDenied('SESSION_ROTATION_REQUIRES_NEW_TOKEN')
    return replace(state, token_digest=replacement, revision=state.revision+1, touched_at=now,
                   idle_expiry=min(now+policy.idle_seconds, state.absolute_expiry))
