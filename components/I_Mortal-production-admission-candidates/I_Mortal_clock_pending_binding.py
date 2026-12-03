"""I_Mortal unselected pending-event SQL/readback codec; not witness proof."""
from I_Mortal_clock_request_binding import reservation_parameters
from I_Mortal_clock_checkpoint_transition import (
    partition_binding, checkpoint_transition, _checkpoint)

_ERROR = "I_MORTAL_CLOCK_PENDING_BINDING_DENIED"
_SCHEMA = "i_mortal_clock_requests_v1"
_COMMAND_ARGS = ",".join(["%s"] * 6 + ["CAST(%s AS bigint)"])
_COLUMNS = ("authority_namespace,server_key_digest,nonce_digest,reservation_digest,"
            "request_digest,context_digest,writer_generation,request_phase,sql_head,"
            "partition_id,stream_digest,before_sequence,before_head,after_sequence,"
            "after_head,event_digest,confirmed")


def _stage(value):
    if type(value) is not str or value not in ("pending", "confirmed"):
        raise ValueError(_ERROR)
    return value


def _digest(value):
    if (type(value) is not bytes or len(value) != 32 or value == bytes(32)):
        raise ValueError(_ERROR)
    return value


def _phase(value):
    if type(value) is not int or value not in (0, 1):
        raise ValueError(_ERROR)
    return value


def pending_parameters(command, phase, expected_checkpoint):
    try:
        _, values = reservation_parameters(command)
        phase = _phase(phase)
        before = _checkpoint(expected_checkpoint)
        if before[0] == 0 and before[1] != partition_binding(command)[2]:
            raise ValueError(_ERROR)
        sql = ("SELECT partition_id,stream_digest,before_sequence,before_head,"
               "after_sequence,after_head,event_digest,request_phase,sql_head FROM "
               + _SCHEMA + ".apply_pending(" + _COMMAND_ARGS
               + ",CAST(%s AS integer),CAST(%s AS bigint),%s)")
        return sql, values + (phase, before[0], before[1])
    except Exception:
        raise ValueError(_ERROR) from None


def event_readback_parameters(command, phase, event_digest, stage):
    try:
        _, values = reservation_parameters(command)
        phase = _phase(phase)
        name = "read_pending" if _stage(stage) == "pending" else "read_confirmed"
        return ("SELECT " + _COLUMNS + " FROM " + _SCHEMA + "." + name
                + "(" + _COMMAND_ARGS + ",CAST(%s AS integer),%s)"), values + (phase, _digest(event_digest))
    except Exception:
        raise ValueError(_ERROR) from None


def validate_event_readback(command, phase, expected_checkpoint, event_row, stage):
    try:
        stage = _stage(stage)
        phase = _phase(phase)
        if type(event_row) is not tuple or len(event_row) != 17:
            raise ValueError(_ERROR)
        if type(event_row[7]) is not int or event_row[7] != phase:
            raise ValueError(_ERROR)
        if (any(type(event_row[i]) is not int for i in (9, 11, 13))
                or any(type(event_row[i]) is not bytes for i in (10, 12, 14, 15))
                or type(event_row[16]) is not bool):
            raise ValueError(_ERROR)
        stored = event_row[:9]
        transition = checkpoint_transition(command, stored, expected_checkpoint)
        partition, stream, before, after, event = transition
        expected = stored + (partition, stream, before[0], before[1],
                             after[0], after[1], event, stage == "confirmed")
        if event_row != expected:
            raise ValueError(_ERROR)
        return transition
    except Exception:
        raise ValueError(_ERROR) from None


def witness_confirmation_parameters(command, phase, expected_checkpoint, pending_row):
    """Private factory DATA ONLY. Caller must first authenticate witness readback.

    This function deliberately cannot claim a head tuple is independent evidence.
    It must never be exposed as an application/agent confirmation endpoint.
    """
    try:
        transition = validate_event_readback(command, phase, expected_checkpoint,
                                             pending_row, "pending")
        _, values = reservation_parameters(command)
        partition, _, _, after, event = transition
        sql = ("SELECT sequence,evidence_head FROM " + _SCHEMA
               + ".confirm_pending(%s,CAST(%s AS integer),%s,CAST(%s AS bigint),%s)")
        return sql, (values[0], partition, event, after[0], after[1])
    except Exception:
        raise ValueError(_ERROR) from None
