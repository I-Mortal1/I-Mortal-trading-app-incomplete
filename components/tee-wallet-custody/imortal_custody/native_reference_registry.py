"""Public-only native reference registry over an independently anchored journal.

Not a native DEK bridge, network service, signed snapshot protocol or production
factory. A local database alone is never independent rollback protection.
"""
from .common import CustodyDenied, canonical, digest, hex_digest, strict_json
from .journal import AuthorizationJournal

_HEX_FIELDS = frozenset(('engine_binding', 'receipt_key_ref', 'receipt_public_key_digest',
    'key_ref', 'public_key', 'scope_digest', 'reference_envelope_digest',
    'enrollment_operation_digest', 'authorization_digest'))


def reference_record(value):
    if type(value) is not dict or set(value) != _HEX_FIELDS | {'protocol_version', 'purpose'}:
        raise CustodyDenied('INVALID_NATIVE_REFERENCE_RECORD')
    value = strict_json(canonical(value))
    if type(value['protocol_version']) is not int or value['protocol_version'] != 1 or type(value['purpose']) is not int or value['purpose'] not in (1, 2):
        raise CustodyDenied('INVALID_NATIVE_REFERENCE_RECORD')
    for field in _HEX_FIELDS:
        if hex_digest(value[field]) == '0' * 64:
            raise CustodyDenied('INVALID_NATIVE_REFERENCE_RECORD')
    return value


class AnchoredNativeReferenceRegistry:
    def __init__(self, *, journal, engine_binding, receipt_key_ref,
                 receipt_public_key_digest, authorize, sealed_record_current):
        if type(journal) is not AuthorizationJournal or not callable(authorize) or not callable(sealed_record_current):
            raise CustodyDenied('NATIVE_REFERENCE_AUTHORITY_REQUIRED')
        self.journal = journal
        self.pins = {name: hex_digest(value) for name, value in (
            ('engine_binding', engine_binding), ('receipt_key_ref', receipt_key_ref),
            ('receipt_public_key_digest', receipt_public_key_digest))}
        if any(value == '0' * 64 for value in self.pins.values()):
            raise CustodyDenied('NATIVE_REFERENCE_AUTHORITY_REQUIRED')
        self.authorize, self.sealed_record_current = authorize, sealed_record_current

    def _record(self, value):
        record = reference_record(value)
        if any(record[name] != value for name, value in self.pins.items()):
            raise CustodyDenied('NATIVE_REFERENCE_IDENTITY_MISMATCH')
        if record['key_ref'] == self.pins['receipt_key_ref']:
            raise CustodyDenied('NATIVE_REFERENCE_IDENTITY_MISMATCH')
        return record

    def _state(self, state):
        if len(state) > 15:
            raise CustodyDenied('NATIVE_REFERENCE_CAPACITY_EXCEEDED')
        result = {}
        envelopes, operations, scopes = set(), set(), set()
        for key, event in state.items():
            if (type(event) is not dict or set(event) != {'request_id', 'request_digest', 'state', 'record'}
                    or event['state'] not in ('native-reference-current-v1', 'native-reference-revoked-v1')):
                raise CustodyDenied('DEDICATED_NATIVE_REFERENCE_STREAM_REQUIRED')
            record = self._record(event['record'])
            if key != record['key_ref'] or event['request_id'] != key or event['request_digest'] != digest(record):
                raise CustodyDenied('INVALID_NATIVE_REFERENCE_EVENT')
            for field, seen in (('reference_envelope_digest', envelopes),
                                ('enrollment_operation_digest', operations), ('scope_digest', scopes)):
                if record[field] in seen:
                    raise CustodyDenied('NATIVE_REFERENCE_BINDING_ALREADY_RESERVED')
                seen.add(record[field])
            result[key] = event
        return result

    def _admit(self, action, record, *, sealed=True):
        # Independent copies prevent authority callbacks rebinding local records.
        if self.authorize(action, digest(record), strict_json(canonical(record))) is not True:
            raise CustodyDenied('NATIVE_REFERENCE_AUTHORIZATION_DENIED')
        if sealed and self.sealed_record_current(strict_json(canonical(record))) is not True:
            raise CustodyDenied('NATIVE_REFERENCE_SEALED_RECORD_NOT_CURRENT')

    def commit(self, value):
        try:
            record = self._record(value)
            self._admit('commit', record)
            def make(state):
                state = self._state(state)
                if record['key_ref'] in state or len(state) >= 15:
                    raise CustodyDenied('NATIVE_REFERENCE_ALREADY_RESERVED_OR_FULL')
                event = {'request_id': record['key_ref'], 'request_digest': digest(record),
                         'state': 'native-reference-current-v1', 'record': record}
                self._state({**state, record['key_ref']: event})
                self._admit('commit', record)
                return event
            self.journal._append(make)
            self.current(record)
            return True
        except Exception:
            raise CustodyDenied('NATIVE_REFERENCE_COMMIT_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None

    def current(self, value):
        try:
            record = self._record(value)
            sequence, head, state = self.journal._current()
            event = self._state(state).get(record['key_ref'])
            if not event or event['state'] != 'native-reference-current-v1' or event['record'] != record:
                raise ValueError()
            self._admit('current', record)
            after = self.journal._current()
            if after[:2] != (sequence, head) or self._state(after[2]).get(record['key_ref']) != event:
                raise ValueError()
            return True
        except Exception:
            raise CustodyDenied('NATIVE_REFERENCE_NOT_CURRENT') from None

    def revoke(self, value):
        try:
            record = self._record(value)
            self._admit('revoke', record, sealed=False)
            def make(state):
                event = self._state(state).get(record['key_ref'])
                if not event or event['state'] != 'native-reference-current-v1' or event['record'] != record:
                    raise ValueError()
                self._admit('revoke', record, sealed=False)
                return {**event, 'state': 'native-reference-revoked-v1'}
            self.journal._append(make)
            self._admit('revoke', record, sealed=False)
            self._state(self.journal._current()[2])
            return True
        except Exception:
            raise CustodyDenied('NATIVE_REFERENCE_REVOCATION_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None

    def snapshot(self):
        try:
            sequence, head, state = self.journal._current()
            events = self._state(state)
            records = [events[key]['record'] for key in sorted(events)
                       if events[key]['state'] == 'native-reference-current-v1']
            result = {'protocol': 'imortal-native-reference-snapshot-v1', **self.pins,
                      'stream': self.journal.stream, 'sequence': sequence, 'head': head, 'records': records}
            self._admit('snapshot', result, sealed=False)
            for record in records:
                self._admit('current', record)
            after = self.journal._current()
            if after[:2] != (sequence, head) or self._state(after[2]) != events:
                raise ValueError()
            return strict_json(canonical(result))
        except Exception:
            raise CustodyDenied('NATIVE_REFERENCE_SNAPSHOT_DENIED') from None
