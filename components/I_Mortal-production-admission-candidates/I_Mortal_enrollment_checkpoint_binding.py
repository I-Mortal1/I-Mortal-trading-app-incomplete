"""I_Mortal unselected private checkpoint-client binding, not authority/enrollment.

Only an independently admitted native enrollment factory may compose this adapter. The
existing signed client authenticates challenge-bound public read/CAS receipts;
this wrapper cannot establish its own root, runtime, enrollment or independence.
"""
import hashlib
import threading

from imortal_custody.I_Mortal_checkpoint_client import SignedCheckpointClient, head
from imortal_custody.common import CustodyDenied, hex_digest, snapshot_public_json


class I_MortalEnrollmentCheckpointBinding:
    __slots__ = ("_client", "_stream", "_writer", "_busy", "_retired")

    def __setattr__(self, name, value):
        raise CustodyDenied("I_MORTAL_IMMUTABLE_CHECKPOINT_BINDING")

    def __delattr__(self, name):
        raise CustodyDenied("I_MORTAL_IMMUTABLE_CHECKPOINT_BINDING")

    def __init__(self, *, client, authority_namespace, account_digest, writer_generation):
        if any(hasattr(self, name) for name in self.__slots__):
            raise CustodyDenied("I_MORTAL_IMMUTABLE_CHECKPOINT_BINDING")
        namespace, account, generation = snapshot_public_json(
            [authority_namespace, account_digest, writer_generation]
        )
        hex_digest(namespace)
        hex_digest(account)
        if namespace == "0" * 64 or account == "0" * 64 or type(client) is not SignedCheckpointClient or type(generation) is not int or not 0 < generation < 2**63:
            raise CustodyDenied("I_MORTAL_CHECKPOINT_BINDING_DENIED")
        # Stable across device/session/store epoch and writer rotation. A new
        # writer must never create a fresh stream to escape old burns/checkpoints.
        stream = hashlib.sha256(
            b"I_Mortal:ENROLLMENT-RESERVATION-CHECKPOINT-STREAM:V1\n"
            + bytes.fromhex(namespace) + bytes.fromhex(account)
        ).hexdigest()
        hex_digest(stream)
        if stream == "0" * 64:
            raise CustodyDenied("I_MORTAL_CHECKPOINT_BINDING_DENIED")
        object.__setattr__(self, "_client", client)
        object.__setattr__(self, "_stream", stream)
        object.__setattr__(self, "_writer", generation)
        object.__setattr__(self, "_busy", threading.Lock())
        object.__setattr__(self, "_retired", threading.Event())

    def _enter(self):
        if self._retired.is_set():
            raise CustodyDenied("I_MORTAL_CHECKPOINT_BINDING_RETIRED")
        if not self._busy.acquire(False):
            raise CustodyDenied("I_MORTAL_CHECKPOINT_BINDING_BUSY")
        if self._retired.is_set():
            self._busy.release()
            raise CustodyDenied("I_MORTAL_CHECKPOINT_BINDING_RETIRED")

    def _shape(self, value):
        value = snapshot_public_json(value)
        if type(value) is not dict or set(value) != {"sequence", "head", "writer_generation"}:
            raise CustodyDenied("I_MORTAL_CHECKPOINT_EXPECTATION_DENIED")
        if type(value["writer_generation"]) is not int or value["writer_generation"] != self._writer:
            raise CustodyDenied("I_MORTAL_CHECKPOINT_EXPECTATION_DENIED")
        parsed = head({"sequence": value["sequence"], "head": value["head"]})
        if parsed["sequence"] > 2**63 - 2 or parsed["head"] == "0" * 64:
            raise CustodyDenied("I_MORTAL_CHECKPOINT_EXPECTATION_DENIED")
        return parsed

    def read_expected(self):
        self._enter()
        try:
            value = head(self._client.read(self._stream))
            # Leave room for a subsequent SQL checkpoint advance.
            if self._retired.is_set() or value["sequence"] > 2**63 - 3 or value["head"] == "0" * 64:
                raise CustodyDenied("I_MORTAL_CHECKPOINT_EXPECTATION_DENIED")
            return {**value, "writer_generation": self._writer}
        except Exception:
            self._retired.set()
            raise CustodyDenied("I_MORTAL_CHECKPOINT_READ_DENIED_OR_UNCERTAIN") from None
        finally:
            self._busy.release()

    def advance_after_verified_commit(self, expected, committed):
        # Structural checks before ports: malformed local input does not retire a
        # legitimate binding. These values MUST come from the native orchestration,
        # never directly from UI/model, raw SQL metadata or an unverified receipt.
        before = self._shape(expected)
        after = self._shape(committed)
        if before["sequence"] > 2**63 - 3 or after["sequence"] != before["sequence"] + 1 or after["head"] == before["head"]:
            raise CustodyDenied("I_MORTAL_CHECKPOINT_ADVANCE_DENIED")
        self._enter()
        try:
            # No discovered-head adoption, expectation reset, retries or refund.
            if self._client.compare_and_swap(self._stream, before, after) is not True or self._retired.is_set():
                raise CustodyDenied("I_MORTAL_CHECKPOINT_CAS_UNCERTAIN")
            # A signed CAS acknowledgment alone is not exact current-state
            # readback. Keep the binding retired if the follow-up is uncertain.
            confirmed = head(self._client.read(self._stream))
            if self._retired.is_set() or confirmed != after:
                raise CustodyDenied("I_MORTAL_CHECKPOINT_CAS_UNCERTAIN")
        except Exception:
            self._retired.set()
            raise CustodyDenied("I_MORTAL_CHECKPOINT_ADVANCE_DENIED_OR_UNCERTAIN") from None
        finally:
            self._busy.release()

    def retire_uncertain(self):
        # Sticky local retirement; never cancels a remote effect or refunds a burn.
        # An external guardian/durable quarantine must outlive this Python object.
        self._retired.set()
