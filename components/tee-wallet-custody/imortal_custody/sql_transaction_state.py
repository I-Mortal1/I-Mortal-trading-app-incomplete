"""I_Mortal trusted SQL driver metadata checks; never connection authority.

Only an independently admitted, exclusively leased driver connection belongs
here. Integer metadata cannot establish TLS, account scope or current admission.
"""
from .common import CustodyDenied
import uuid


def require_idle_transaction(connection):
    try:
        value = connection.info.transaction_status
        # Preserve real libpq/IntEnum integer compatibility without bool equality
        # or user-defined conversion/comparison hooks deciding the result.
        if type(value) is bool or not issubclass(type(value), int):
            raise ValueError()
        status = int.__int__(value)
        if type(status) is not int or status != 0:
            raise ValueError()
    except Exception:
        raise CustodyDenied('IDLE_SQL_TRANSACTION_REQUIRED') from None


def require_revision_acknowledgement(row, expected):
    """Exact default-driver tuple/int result only; never call row/value hooks."""
    if (type(expected) is not int or not 1 <= expected < 2**63
            or type(row) is not tuple or len(row) != 1
            or type(row[0]) is not int or row[0] != expected):
        raise CustodyDenied('SQL_REVISION_ACKNOWLEDGEMENT_REQUIRED')


def sql_uuid(value):
    try:
        if type(value) is uuid.UUID:
            return str(value)
        if type(value) is not str or len(value) != 36:
            raise ValueError()
        result = str(uuid.UUID(value))
        if result != value:raise ValueError()
        return result
    except Exception:
        raise CustodyDenied('SQL_UUID_VALUE_REQUIRED') from None


def sql_record_bytes(value, *, nonce=False):
    """Bound native driver buffers before copying; no arbitrary __bytes__ hook."""
    try:
        if type(nonce) is not bool:raise ValueError()
        maximum = 12 if nonce else 66576
        if type(value) in (bytes, bytearray):
            size = len(value)
        elif type(value) is memoryview:
            if value.ndim != 1 or value.itemsize != 1 or not value.c_contiguous:
                raise ValueError()
            size = value.nbytes
        else:raise ValueError()
        if nonce and size != 12:
            raise ValueError()
        if not nonce and (not 1040 <= size <= maximum or (size-16)%1024):
            raise ValueError()
        result = value.tobytes() if type(value) is memoryview else bytes(value)
        if len(result) != size:raise ValueError()
        return result
    except Exception:
        raise CustodyDenied('SQL_RECORD_BUFFER_REQUIRED') from None
