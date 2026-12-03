"""I_Mortal unselected public transition codec; no witness or authorization."""
import hashlib
from I_Mortal_clock_request_binding import (
    reservation_parameters, validate_reserved, validate_consumed, _head)

_ERROR = "I_MORTAL_CLOCK_CHECKPOINT_TRANSITION_DENIED"
PARTITION_COUNT = 256


def _checkpoint(value):
    if type(value) is not dict or any(type(k) is not str for k in value):
        raise ValueError(_ERROR)
    if set(value) != {"sequence", "head"}:
        raise ValueError(_ERROR)
    sequence, digest = value["sequence"], value["head"]
    if (type(sequence) is not int or not 0 <= sequence < 2**63 - 1
            or type(digest) is not str or len(digest) != 64
            or any(c not in "0123456789abcdef" for c in digest)
            or digest == "0" * 64):
        raise ValueError(_ERROR)
    return sequence, bytes.fromhex(digest)


def partition_binding(command):
    """Fixed routing; caller cannot select a shard/stream/writer to reset trust."""
    try:
        _, values = reservation_parameters(command)
        namespace, server, nonce = values[:3]
        index = hashlib.sha256(
            b"I_Mortal:CLOCK-CHECKPOINT-PARTITION:V1\n"
            + namespace + server + nonce).digest()[0]
        scope = namespace + bytes([index])
        stream = hashlib.sha256(b"I_Mortal:CLOCK-CHECKPOINT-STREAM:V1\n" + scope).digest()
        genesis = hashlib.sha256(b"I_Mortal:CLOCK-CHECKPOINT-GENESIS:V1\n" + scope).digest()
        return index, stream, genesis
    except Exception:
        raise ValueError(_ERROR) from None


def checkpoint_transition(command, stored_row, expected_checkpoint):
    """Immutable (partition, stream, before, after, event) consistency tuple.

    Native factory must authenticate SQL provenance and current expected head.
    Durable SQL must reserve the exact event/partition expectation before CAS.
    This stateless codec cannot detect repeat submissions or database rollback.
    """
    try:
        _, values = reservation_parameters(command)
        if type(stored_row) is not tuple or len(stored_row) != 9:
            raise ValueError(_ERROR)
        phase = stored_row[7]
        if type(phase) is not int or phase not in (0, 1):
            raise ValueError(_ERROR)
        transition = (phase, stored_row[8])
        if phase == 0:
            validated = validate_reserved(command, transition, stored_row)
        else:
            validated = validate_consumed(command, _head(values).hex(), transition, stored_row)
        partition, stream, genesis = partition_binding(command)
        before = _checkpoint(expected_checkpoint)
        if before[0] == 0 and before[1] != genesis:
            raise ValueError(_ERROR)
        event = hashlib.sha256(
            b"I_Mortal:CLOCK-CHECKPOINT-EVENT:V1\n" + b"".join(validated[:6])
            + validated[6].to_bytes(8, "big") + bytes([phase]) + validated[8]).digest()
        after_head = hashlib.sha256(
            b"I_Mortal:CLOCK-CHECKPOINT-ADVANCE:V1\n" + stream
            + before[0].to_bytes(8, "big") + before[1] + event).digest()
        return partition, stream, before, (before[0] + 1, after_head), event
    except Exception:
        raise ValueError(_ERROR) from None
