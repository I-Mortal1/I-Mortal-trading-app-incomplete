"""I_Mortal fixed database call mapping; no connection, SQL execution or authority.

Trusted native executor must rederive this mapping from the admitted original
operation, check independently pinned current catalog/function bodies/permissions,
bind typed parameters and wait for commit proof. Never execute a caller-created
call object or install this mapper as a model tool. No credentials are accepted.
"""
from dataclasses import dataclass, fields

from market_journal_receiver import JournalOperation, parse_journal_operation


def _deny():
    raise ValueError('PUBLIC_MARKET_DATABASE_MAPPING_REQUIRED') from None


@dataclass(frozen=True, slots=True, repr=False)
class JournalDatabaseCall:
    operation: str
    function_signature: str
    parameter_types: tuple
    parameters: tuple
    operation_digest: str
    store_epoch: str

    def __repr__(self):
        return '<I_Mortal fixed journal database call; redacted>'


def map_database_call(operation, *, store_epoch):
    """Map exact canonical wire only. A mapping grants no execution permission."""
    try:
        if type(operation) is not JournalOperation:
            _deny()
        parsed = parse_journal_operation(operation.wire, store_epoch=store_epoch)
        # Reject dataclass/wire drift, including altered scalar types, before
        # translating any metadata into a native database operation.
        for field in fields(JournalOperation):
            actual, expected = getattr(operation, field.name), getattr(parsed, field.name)
            if type(actual) is not type(expected) or actual != expected:
                _deny()
        parameters = tuple(bytes.fromhex(value) for value in
            (parsed.account_ref, parsed.request_id, parsed.request_digest,
             parsed.epoch_ref, parsed.catalog_ref, parsed.reservation_id)) + (parsed.expires_ms,)
        types = ('bytea',)*6 + ('bigint',)
        if parsed.operation == 'reserve':
            signature = 'i_mortal_market_requests_v1.reserve(bytea,bytea,bytea,bytea,bytea,bytea,bigint)'
        else:
            signature = 'i_mortal_market_requests_v1.record_outcome(bytea,bytea,bytea,bytea,bytea,bytea,bigint,text)'
            parameters += (parsed.outcome,)
            types += ('text',)
        return JournalDatabaseCall(parsed.operation, signature, types, parameters,
                                   parsed.digest, parsed.store_epoch)
    except Exception:
        _deny()
