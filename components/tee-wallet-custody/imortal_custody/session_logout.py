"""Request-owned protected logout preparation/commit, NOT a public login route.

Uses a completed current-session validation AND an independently approved session
write. Never retains a bearer token or grants account/wallet/agent permissions.
Real attested transport, roots/checkpoints and deployed composition are required.
"""
from copy import deepcopy
from dataclasses import replace
from .common import CustodyDenied, hex_digest
from .session_change import _ProtectedSessionChange


class ProtectedSessionLogout(_ProtectedSessionChange):
    def __repr__(self):
        return 'ProtectedSessionLogout [redacted]'

    def prepare(self, *, plan, challenge, root_receipt, write_intent_ref):
        if not self._lock.acquire(blocking=False):
            raise CustodyDenied('PROTECTED_LOGOUT_BUSY')
        try:
            if self._phase != 'new' or self._closed.is_set():
                raise ValueError()
            self._phase = 'preparing'
            hex_digest(write_intent_ref)
            now = self._capture(plan=plan, challenge=challenge, root_receipt=root_receipt,
                write_intent_ref=write_intent_ref)
            state = self._state
            self._revoked = replace(state, revoked=True, revision=state.revision+1, touched_at=now)
            write_plan = self.validation.sessions.write_plan(state=self._revoked, previous=state, intent_ref=self._intent)
            self._current()
            self._phase = 'prepared'
            return deepcopy(write_plan)
        except Exception:
            self._phase = 'failed'
            raise CustodyDenied('PROTECTED_LOGOUT_PREPARATION_DENIED') from None
        finally:
            self._lock.release()

    def commit(self, *, challenge, root_receipt):
        if not self._lock.acquire(blocking=False):
            raise CustodyDenied('PROTECTED_LOGOUT_BUSY')
        try:
            if self._phase != 'prepared':
                raise ValueError()
            self._phase = 'committing'
            self._current()
            result = self.validation.sessions.save(state=self._revoked, previous=self._state,
                intent_ref=self._intent, challenge=deepcopy(challenge), root_receipt=deepcopy(root_receipt))
            self._roots()
            event, state = self.validation.sessions._load(self._subject['session_ref'])
            expected = dict(session_ref=self._subject['session_ref'], revision=self._revoked.revision,
                revoked=True, session_issued=False, can_transact=False)
            if result != expected or state != self._revoked or not self.validation.sessions.is_current(event):
                raise ValueError()
            self._roots()
            self._phase = 'committed'
            return expected
        except Exception:
            self._phase = 'failed'
            raise CustodyDenied('PROTECTED_LOGOUT_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None
        finally:
            self._lock.release()

    def close(self):
        # Interrupts future checks; cannot undo a write already durably committed.
        self._closed.set()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
