"""I_Mortal unselected independent account fence binding; no local authority."""
import hashlib
import threading

from imortal_custody.I_Mortal_checkpoint_client import SignedCheckpointClient, head
from imortal_custody.common import CustodyDenied, canonical, hex_digest, snapshot_public_json
from I_Mortal_enrollment_sql_parameters import reservation_parameters

_ERROR = "I_MORTAL_ENROLLMENT_ACCOUNT_FENCE_DENIED_OR_UNCERTAIN"
_STAGES = frozenset(("before-ownership", "ownership", "checkpoint-read", "sql-reservation",
                     "checkpoint-advance", "ownership-finalize"))


class I_MortalEnrollmentAccountFence:
    __slots__ = ("_client", "_namespace", "_account", "_writer", "_stream", "_clean",
                 "_lock", "_retired", "_blocked")

    def __setattr__(self, name, value):
        raise CustodyDenied(_ERROR)

    def __delattr__(self, name):
        raise CustodyDenied(_ERROR)

    def __init__(self, *, client, authority_namespace, account_digest, writer_generation):
        if any(hasattr(self, name) for name in self.__slots__):
            raise CustodyDenied(_ERROR)
        try:
            namespace, account, writer = snapshot_public_json(
                [authority_namespace, account_digest, writer_generation])
            if (type(client) is not SignedCheckpointClient or type(writer) is not int
                    or not 0 < writer < 2**63 or type(namespace) is not str or type(account) is not str
                    or hex_digest(namespace) == "0" * 64 or hex_digest(account) == "0" * 64):
                raise CustodyDenied(_ERROR)
            scope = bytes.fromhex(namespace) + bytes.fromhex(account)
            stream = hashlib.sha256(b"I_Mortal:ENROLLMENT-ACCOUNT-FENCE-STREAM:V1\n" + scope).hexdigest()
            clean = hashlib.sha256(b"I_Mortal:ENROLLMENT-ACCOUNT-FENCE-CLEAN:V1\n" + scope).hexdigest()
            if stream == "0" * 64 or clean == "0" * 64:
                raise CustodyDenied(_ERROR)
            for name, value in (("_client", client), ("_namespace", namespace),
                                ("_account", account), ("_writer", writer),
                                ("_stream", stream), ("_clean", clean),
                                ("_lock", threading.Lock()), ("_retired", threading.Event()),
                                ("_blocked", threading.Event())):
                object.__setattr__(self, name, value)
        except Exception:
            raise CustodyDenied(_ERROR) from None

    def _enter(self):
        if self._retired.is_set() or not self._lock.acquire(False):
            raise CustodyDenied(_ERROR)
        if self._retired.is_set():
            self._lock.release()
            raise CustodyDenied(_ERROR)

    def _read(self):
        value = head(self._client.read(self._stream))
        if value["head"] == "0" * 64 or self._retired.is_set():
            raise CustodyDenied(_ERROR)
        if value["sequence"] == 0 and value["head"] != self._clean:
            raise CustodyDenied(_ERROR)
        return value

    def require_clear(self):
        self._enter()
        try:
            value = self._read()
            if value["sequence"] != 0 or self._blocked.is_set():
                self._blocked.set()
                raise CustodyDenied(_ERROR)
            # None is ABI completion only; real client/root/witness admission is
            # an external native factory prerequisite, not this public hash.
        except Exception:
            self._retired.set()
            raise CustodyDenied(_ERROR) from None
        finally:
            self._lock.release()

    def ensure_blocked(self, command, stage):
        try:
            action, point = snapshot_public_json([command, stage])
            if (type(point) is not str or point not in _STAGES
                    or type(action) is not dict
                    or action.get("authority_namespace") != self._namespace
                    or action.get("account_digest") != self._account
                    or type(action.get("writer_generation")) is not int
                    or action["writer_generation"] != self._writer):
                raise CustodyDenied(_ERROR)
            reservation_parameters(action, {"sequence": 0, "head": self._clean,
                                           "writer_generation": self._writer})
            blocked = hashlib.sha256(
                b"I_Mortal:ENROLLMENT-ACCOUNT-FENCE-BLOCKED:V1\n"
                + canonical({"command": action, "stage": point})).hexdigest()
            if blocked == "0" * 64 or blocked == self._clean:
                raise CustodyDenied(_ERROR)
        except Exception:
            raise CustodyDenied(_ERROR) from None
        self._enter()
        try:
            before = self._read()
            if before["sequence"] != 0:
                self._blocked.set()
                return  # Fresh authenticated existing blocked state; no reset.
            after = {"sequence": 1, "head": blocked}
            if (self._client.compare_and_swap(self._stream, before, after) is not True
                    or self._retired.is_set() or self._read() != after):
                raise CustodyDenied(_ERROR)
            self._blocked.set()
        except Exception:
            self._retired.set()
            raise CustodyDenied(_ERROR) from None
        finally:
            self._lock.release()

    def retire_uncertain(self):
        self._retired.set()
