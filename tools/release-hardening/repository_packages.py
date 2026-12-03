"""I_Mortal unselected public Packages structure, never SDK/package authority.

The exact bytes must separately be bound to an admitted Release index. The XZ
helper below supplies bounded decoding, not trusted provenance or selection.
Only bounded version/closed-cohort consistency checks are provided. No automatic
dependency resolution, fetch/extract/install, filesystem access or trusted
selection occurs here.
"""
from dataclasses import dataclass
import hashlib
import json
import re

MAX_INDEX_BYTES = 8 * 1024 * 1024
MAX_RECORDS = 4096
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True)
class PublicPackageRelation:
    kind: str
    package: str
    operator: str
    version: str


@dataclass(frozen=True)
class PackageArchiveRecord:
    package: str
    version: str
    architecture: str
    filename: str
    archive_bytes: int
    archive_sha256: str
    relations: tuple[PublicPackageRelation, ...] = ()
    relations_supported: bool = True


@dataclass(frozen=True)
class PackageIndexObservation:
    index_sha256: str
    records: tuple[PackageArchiveRecord, ...]


@dataclass(frozen=True)
class ArchiveDigestObservation:
    archive_bytes: int
    archive_sha256: str


@dataclass(frozen=True)
class UntrustedDecodedIndex:
    compressed_sha256: str
    uncompressed_sha256: str
    payload: bytes


@dataclass(frozen=True)
class UntrustedPackageChainObservation:
    release_sha256: str
    compressed_index_sha256: str
    uncompressed_index_sha256: str
    package_record: PackageArchiveRecord
    archive: ArchiveDigestObservation


@dataclass(frozen=True)
class UntrustedSdkCohortObservation:
    index_sha256: str
    records: tuple[PackageArchiveRecord, ...]


@dataclass(frozen=True)
class PublicDebMember:
    name: str
    offset: int
    member_bytes: int
    member_sha256: str


@dataclass(frozen=True)
class UntrustedDebEnvelope:
    archive: ArchiveDigestObservation
    control: PublicDebMember
    data: PublicDebMember


@dataclass(frozen=True)
class UntrustedControlObservation:
    package: str
    version: str
    architecture: str
    relations: tuple[PublicPackageRelation, ...]
    control_sha256: str
    tar_sha256: str
    member_names: tuple[str, ...]
    maintainer_script_names: tuple[str, ...]


@dataclass(frozen=True)
class UntrustedDebControlObservation:
    envelope: UntrustedDebEnvelope
    control: UntrustedControlObservation


@dataclass(frozen=True)
class PublicDataTarMember:
    path: str
    kind: str
    mode: int
    offset: int
    member_bytes: int
    member_sha256: str


@dataclass(frozen=True)
class UntrustedDataTarObservation:
    tar_sha256: str
    members: tuple[PublicDataTarMember, ...]
    total_file_bytes: int


@dataclass(frozen=True)
class UntrustedDebInventory:
    package: UntrustedDebControlObservation
    data: UntrustedDataTarObservation


@dataclass(frozen=True)
class PublicMergedMember:
    source_index: int
    member: PublicDataTarMember


@dataclass(frozen=True)
class UntrustedMergedInventory:
    source_tar_sha256: tuple[str, ...]
    members: tuple[PublicMergedMember, ...]
    total_file_bytes: int


@dataclass(frozen=True)
class UntrustedManifestComparison:
    manifest_sha256: str
    source_count: int
    member_count: int
    total_file_bytes: int


def _deny():
    raise ValueError('REPOSITORY_PACKAGES_DENIED')


def _record(package, version, architecture, filename, size, digest):
    strings = (package, version, architecture, filename, size, digest)
    if any(type(value) is not str for value in strings):
        _deny()
    if (re.fullmatch(r'[a-z0-9][a-z0-9+.-]{0,127}', package) is None
            or re.fullmatch(r'[0-9][A-Za-z0-9.+:~\-]{0,255}', version) is None
            or re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}', architecture) is None
            or not 1 <= len(filename) <= 512
            or re.fullmatch(r'pool/[A-Za-z0-9_+.~/@\-]+\.deb', filename) is None
            or any(part in ('', '.', '..') for part in filename.split('/'))
            or re.fullmatch(r'[1-9][0-9]{0,15}', size) is None
            or int(size) > 9007199254740991
            or re.fullmatch(r'[a-f0-9]{64}', digest) is None):
        _deny()
    _split_public_debian_version(version)
    return PackageArchiveRecord(package, version, architecture, filename, int(size), digest)


def parse_public_packages(raw):
    """Return exact required public fields; ignore bounded unrelated metadata.

    Field names are case-insensitive; duplicates, including case variants, deny.
    Required archive fields cannot continue across lines. UTF-8 descriptions
    may be present but are never returned or treated as instructions/policy.
    Declared archive sizes are scalars, not allocation or download permission.
    """
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_INDEX_BYTES or not raw.endswith(b'\n'):
        _deny()
    try:
        text = raw.decode('utf-8', 'strict')
        if any(ord(c) < 32 and c not in '\n\t' or ord(c) == 127 for c in text):
            _deny()
        lines = text.split('\n')
        if len(lines) > 65536 or any(len(line) > 4096 for line in lines):
            _deny()
        required = ('package', 'version', 'architecture', 'filename', 'size', 'sha256')
        fields = {}
        current = None
        records = []
        seen = set()
        seen_paths = set()

        def finish():
            if not fields:
                return
            if not set(required) <= fields.keys() or any(len(fields[key]) != 1 for key in required):
                _deny()
            values = [fields[key][0] for key in required]
            record = _record(*values)
            relations = []
            relations_supported = True
            for kind in ('depends', 'pre-depends', 'conflicts', 'breaks'):
                if kind in fields:
                    try:
                        relations.extend(_parse_public_relations(kind, fields[kind]))
                    except ValueError:
                        # Unselected records may use richer Debian syntax.
                        # Preserve an explicit denial flag, never raw relation
                        # text or an assumption that missing edges are safe.
                        relations_supported = False
            record = PackageArchiveRecord(record.package, record.version, record.architecture,
                record.filename, record.archive_bytes, record.archive_sha256,
                tuple(relations), relations_supported)
            identity = (record.package, record.version, record.architecture)
            if identity in seen or record.filename in seen_paths or len(records) >= MAX_RECORDS:
                _deny()
            seen.add(identity)
            seen_paths.add(record.filename)
            records.append(record)

        for line in lines:
            if not line:
                finish()
                fields = {}
                current = None
                continue
            if line[0] in ' \t':
                if current is None:
                    _deny()
                fields[current].append(line[1:])
                continue
            name, separator, value = line.partition(':')
            if (not separator or re.fullmatch(r'[A-Za-z][A-Za-z0-9-]{0,63}', name) is None
                    or value and not value.startswith(' ')):
                _deny()
            current = name.lower()
            if current in fields or len(fields) >= 128:
                _deny()
            fields[current] = [value[1:] if value else '']
        if not records:
            _deny()
        return PackageIndexObservation(hashlib.sha256(raw).hexdigest(), tuple(records))
    except (ValueError, TypeError, UnicodeError, OverflowError):
        _deny()


def match_public_archive_record(raw, *, package, version, architecture,
                                filename, archive_bytes, archive_sha256):
    """Exact supplied-expectation comparison only; no authenticated selection."""
    if type(archive_bytes) is not int or not 1 <= archive_bytes <= 9007199254740991:
        _deny()
    expected = _record(package, version, architecture, filename, str(archive_bytes), archive_sha256)
    observation = parse_public_packages(raw)
    matches = tuple(record for record in observation.records
                    if (record.package, record.version, record.architecture)
                    == (expected.package, expected.version, expected.architecture))
    if len(matches) != 1 or _archive_record_fields(matches[0]) != _archive_record_fields(expected):
        _deny()
    return matches[0]


def inspect_public_archive(raw, *, expected_bytes, expected_sha256, maximum_bytes):
    """Check already-received archive bytes; never extract or admit a package.

    The transport must enforce its own preallocation/capture budget. This hard
    implementation ceiling is not a selected operative download policy.
    """
    if (type(expected_bytes) is not int or type(maximum_bytes) is not int
            or not 1 <= expected_bytes <= maximum_bytes <= MAX_ARCHIVE_BYTES
            or type(expected_sha256) is not str
            or re.fullmatch(r'[a-f0-9]{64}', expected_sha256) is None
            or type(raw) is not bytes or len(raw) != expected_bytes):
        _deny()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != expected_sha256:
        _deny()
    return ArchiveDigestObservation(len(raw), digest)


def decompress_public_index_xz(raw, *, maximum_input_bytes, maximum_output_bytes,
                               maximum_expansion_ratio, decoder_memory_bytes):
    """Decode one XZ stream under explicit candidate bounds, without file IO.

    Only CRC64/SHA256 container checks are supported by this narrow profile;
    neither authenticates origin. Trailing data, padding and concatenated streams
    deny. Native liblzma/runtime qualification and an external CPU/wall watchdog
    remain mandatory; a Python loop cannot interrupt a stalled native call.
    Bounds are implementation ceilings, not independently selected policy.
    """
    if (type(raw) is not bytes
            or type(maximum_input_bytes) is not int
            or not 1 <= maximum_input_bytes <= MAX_INDEX_BYTES
            or not 1 <= len(raw) <= maximum_input_bytes
            or type(maximum_output_bytes) is not int
            or not 1 <= maximum_output_bytes <= MAX_INDEX_BYTES
            or type(maximum_expansion_ratio) is not int
            or not 1 <= maximum_expansion_ratio <= 1024
            or type(decoder_memory_bytes) is not int
            or not 1024 * 1024 <= decoder_memory_bytes <= 64 * 1024 * 1024):
        _deny()
    # Import native codec only after public input/configuration type checks.
    import lzma
    output = bytearray()
    try:
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=decoder_memory_bytes)
        offset = 0
        calls = 0
        limit = min(maximum_output_bytes, len(raw) * maximum_expansion_ratio)
        maximum_calls = (len(raw) + 4095) // 4096 + (limit + 4095) // 4096 + 16
        while not decoder.eof:
            calls += 1
            if calls > maximum_calls:
                _deny()
            if decoder.needs_input:
                if offset >= len(raw):
                    _deny()
                chunk = raw[offset:offset + 4096]
                offset += len(chunk)
            else:
                chunk = b''
            remaining = limit - len(output)
            block = decoder.decompress(chunk, max_length=min(4096, remaining + 1))
            if type(block) is not bytes or len(block) > remaining:
                _deny()
            if not block and not decoder.needs_input and not decoder.eof:
                _deny()
            output.extend(block)
        if (offset != len(raw) or decoder.unused_data or not output
                or decoder.check not in (lzma.CHECK_CRC64, lzma.CHECK_SHA256)):
            _deny()
        payload = bytes(output)
        return UntrustedDecodedIndex(hashlib.sha256(raw).hexdigest(),
                                     hashlib.sha256(payload).hexdigest(), payload)
    except (lzma.LZMAError, EOFError, ValueError, TypeError, OverflowError):
        _deny()
    finally:
        output.clear()


def inspect_public_package_chain(release_payload, compressed_index, archive, *,
                                 expected_origin, expected_label, expected_suite,
                                 expected_codename, component, index_architecture,
                                 package, version, package_architecture, filename,
                                 archive_bytes, archive_sha256, now,
                                 maximum_release_age_seconds,
                                 maximum_future_skew_seconds,
                                 maximum_index_input_bytes,
                                 maximum_index_output_bytes,
                                 maximum_expansion_ratio, decoder_memory_bytes,
                                 maximum_archive_bytes):
    """Data consistency relative to supplied expectations, NEVER admission.

    The Release bytes and profile/time must independently come from protected
    admitted sources. Caller-fabricated metadata can satisfy every hash here.
    No verified Boolean/signature receipt is accepted or invented. Requires both
    compressed and uncompressed index entries in the same Release snapshot.
    Version equality is not minimum-version/security/dependency qualification.
    """
    if (type(component) is not str or type(index_architecture) is not str
            or re.fullmatch(r'[a-z0-9][a-z0-9+.-]{0,63}', component) is None
            or re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}', index_architecture) is None
            or type(archive_bytes) is not int or type(maximum_archive_bytes) is not int
            or not 1 <= archive_bytes <= maximum_archive_bytes <= MAX_ARCHIVE_BYTES):
        _deny()
    expected = _record(package, version, package_architecture, filename,
                       str(archive_bytes), archive_sha256)
    if expected.architecture not in (index_architecture, 'all'):
        _deny()
    from repository_freshness import inspect_release_freshness
    from repository_index import inspect_index_binding
    from repository_metadata import parse_release_metadata
    try:
        freshness = inspect_release_freshness(
            release_payload, expected_origin=expected_origin, expected_label=expected_label,
            expected_suite=expected_suite, expected_codename=expected_codename, now=now,
            maximum_age_seconds=maximum_release_age_seconds,
            maximum_future_skew_seconds=maximum_future_skew_seconds)
        metadata = parse_release_metadata(release_payload)
        if component not in metadata.components or index_architecture not in metadata.architectures:
            _deny()
        base = component + '/binary-' + index_architecture + '/Packages'
        compressed = inspect_index_binding(
            release_payload, compressed_index, expected_path=base + '.xz',
            maximum_index_bytes=maximum_index_input_bytes)
        decoded = decompress_public_index_xz(
            compressed_index, maximum_input_bytes=maximum_index_input_bytes,
            maximum_output_bytes=maximum_index_output_bytes,
            maximum_expansion_ratio=maximum_expansion_ratio,
            decoder_memory_bytes=decoder_memory_bytes)
        uncompressed = inspect_index_binding(
            release_payload, decoded.payload, expected_path=base,
            maximum_index_bytes=maximum_index_output_bytes)
        matched = match_public_archive_record(
            decoded.payload, package=expected.package, version=expected.version,
            architecture=expected.architecture, filename=expected.filename,
            archive_bytes=expected.archive_bytes, archive_sha256=expected.archive_sha256)
        archive_observation = inspect_public_archive(
            archive, expected_bytes=matched.archive_bytes,
            expected_sha256=matched.archive_sha256, maximum_bytes=maximum_archive_bytes)
        return UntrustedPackageChainObservation(
            freshness.payload_sha256, compressed.index_sha256,
            uncompressed.index_sha256, matched, archive_observation)
    except (ValueError, TypeError, UnicodeError, OverflowError):
        _deny()


def _split_public_debian_version(value):
    # Conservative bounded profile: upstream starts with an ASCII digit;
    # unsupported forms deny rather than silently adopting another grammar.
    if type(value) is not str or not 1 <= len(value) <= 512:
        _deny()
    epoch = '0'
    remainder = value
    if ':' in value:
        epoch, remainder = value.split(':', 1)
        if re.fullmatch(r'[0-9]+', epoch) is None or _numeric_order(epoch, '2147483647') > 0:
            _deny()
    if '-' in remainder:
        upstream, revision = remainder.rsplit('-', 1)
        if re.fullmatch(r'[A-Za-z0-9+.~]+', revision) is None:
            _deny()
    else:
        upstream, revision = remainder, '0'
    if re.fullmatch(r'[0-9][A-Za-z0-9.+~\-]*', upstream) is None:
        _deny()
    return epoch, upstream, revision


def _numeric_order(left, right):
    left, right = left.lstrip('0') or '0', right.lstrip('0') or '0'
    if len(left) != len(right):
        return 1 if len(left) > len(right) else -1
    return (left > right) - (left < right)


def _version_part_order(left, right):
    def digit(char):
        return '0' <= char <= '9'

    def order(char):
        if char == '~':
            return -1
        if not char or digit(char):
            return 0
        if 'A' <= char <= 'Z' or 'a' <= char <= 'z':
            return ord(char)
        return ord(char) + 256

    first = second = 0
    while first < len(left) or second < len(right):
        while ((first < len(left) and not digit(left[first]))
               or (second < len(right) and not digit(right[second]))):
            a = order(left[first] if first < len(left) else '')
            b = order(right[second] if second < len(right) else '')
            if a != b:
                return 1 if a > b else -1
            first += first < len(left)
            second += second < len(right)
        start_first, start_second = first, second
        while first < len(left) and digit(left[first]):
            first += 1
        while second < len(right) and digit(right[second]):
            second += 1
        result = _numeric_order(left[start_first:first], right[start_second:second])
        if result:
            return result
    return 0


def compare_public_debian_versions(left, right):
    """Return -1/0/1 for a bounded Debian-format subset, never SDK selection.

    Public strings only, no native tool invocation or integer-overflow-dependent
    conversion. Debian version ordering does not establish security suitability,
    dependency compatibility, origin, current advisories or antirollback consent.
    Independently qualify against the selected native reference before use.
    """
    first = _split_public_debian_version(left)
    second = _split_public_debian_version(right)
    epoch = _numeric_order(first[0], second[0])
    if epoch:
        return epoch
    upstream = _version_part_order(first[1], second[1])
    return upstream if upstream else _version_part_order(first[2], second[2])


def _archive_record_fields(record):
    return (record.package, record.version, record.architecture, record.filename,
            record.archive_bytes, record.archive_sha256)


def _parse_public_relations(kind, lines):
    # Deliberately no alternatives, virtual Provides, multiarch qualifiers,
    # architecture restrictions or build profiles. Unsupported forms deny.
    text = ' '.join(lines).strip(' \t')
    if not text or len(text) > 8192:
        _deny()
    terms = text.split(',')
    if len(terms) > 128:
        _deny()
    result = []
    for term in terms:
        match = re.fullmatch(r'[ \t]*([a-z0-9][a-z0-9+.-]{0,127})'
            r'(?:[ \t]+\((<<|<=|=|>=|>>)[ \t]+([^() \t]+)\))?[ \t]*', term)
        if match is None:
            _deny()
        package, operator, version = match.groups()
        if version is not None:
            _split_public_debian_version(version)
        result.append(PublicPackageRelation(kind, package, operator or '', version or ''))
    return result


def _relation_matches(relation, version):
    if not relation.operator:
        return True
    comparison = compare_public_debian_versions(version, relation.version)
    return {'<<': comparison < 0, '<=': comparison <= 0, '=': comparison == 0,
            '>=': comparison >= 0, '>>': comparison > 0}[relation.operator]


def inspect_public_sdk_cohort(raw, *, expected_rows, minimum_versions, architecture):
    """Check one exact supplied glibc SDK cohort, not trusted resolution/install.

    expected_rows: exact tuples of (package, version, architecture, filename,
    archive_bytes, sha256). minimum_versions: exact tuples of (package, version),
    one per selected package. All expectations require independent protected
    enrollment elsewhere; caller-fabricated metadata/floors can pass this helper.
    No alternative/provider/multiarch resolution, script execution or downloads.
    """
    if (type(architecture) is not str
            or re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}', architecture) is None
            or type(expected_rows) is not tuple or not 5 <= len(expected_rows) <= 128
            or type(minimum_versions) is not tuple or len(minimum_versions) != len(expected_rows)):
        _deny()
    expected = {}
    for row in expected_rows:
        if type(row) is not tuple or len(row) != 6 or type(row[4]) is not int or not 1 <= row[4] <= 9007199254740991:
            _deny()
        record = _record(row[0], row[1], row[2], row[3], str(row[4]), row[5])
        if record.package in expected or record.architecture not in (architecture, 'all'):
            _deny()
        expected[record.package] = record
    core = ('libc6', 'libc-bin', 'libc6-dev', 'libc-dev-bin')
    if not set((*core, 'libgcc-s1')) <= expected.keys():
        _deny()
    if any(expected[name].architecture != architecture for name in (*core, 'libgcc-s1')):
        _deny()
    if len({expected[name].version for name in core}) != 1:
        _deny()
    floors = {}
    for pair in minimum_versions:
        if type(pair) is not tuple or len(pair) != 2 or type(pair[0]) is not str or pair[0] not in expected or pair[0] in floors:
            _deny()
        _split_public_debian_version(pair[1])
        floors[pair[0]] = pair[1]
    if floors.keys() != expected.keys():
        _deny()
    observation = parse_public_packages(raw)
    selected = {}
    for record in observation.records:
        wanted = expected.get(record.package)
        if wanted is not None and _archive_record_fields(record) == _archive_record_fields(wanted):
            if record.package in selected:
                _deny()
            selected[record.package] = record
    if selected.keys() != expected.keys():
        _deny()
    for name, record in selected.items():
        if not record.relations_supported or compare_public_debian_versions(record.version, floors[name]) < 0:
            _deny()
        for relation in record.relations:
            target = selected.get(relation.package)
            if relation.kind in ('depends', 'pre-depends'):
                if target is None or not _relation_matches(relation, target.version):
                    _deny()
            elif target is not None and _relation_matches(relation, target.version):
                _deny()
    return UntrustedSdkCohortObservation(observation.index_sha256,
                                         tuple(selected[name] for name in sorted(selected)))


def inspect_public_deb_envelope(raw, *, expected_bytes, expected_sha256,
                                maximum_archive_bytes, maximum_control_bytes,
                                maximum_data_bytes):
    """Inspect a bounded three-member deb2.0 subset, never extract or execute.

    Compression suffixes label opaque bytes only; they do not enable a codec.
    No ar extensions, extra members or future minor format versions are accepted
    by this deliberately narrow profile. Member ownership/modes are never
    applied. Inner tar path/type and control identity checks remain mandatory.
    """
    if (type(maximum_control_bytes) is not int or not 1 <= maximum_control_bytes <= 4 * 1024 * 1024
            or type(maximum_data_bytes) is not int or not 1 <= maximum_data_bytes <= MAX_ARCHIVE_BYTES):
        _deny()
    archive_observation = inspect_public_archive(
        raw, expected_bytes=expected_bytes, expected_sha256=expected_sha256,
        maximum_bytes=maximum_archive_bytes)
    if not raw.startswith(b'!<arch>\n'):
        _deny()
    offset = 8
    members = []
    control_names = ('control.tar', 'control.tar.gz', 'control.tar.xz', 'control.tar.zst')
    data_names = ('data.tar', 'data.tar.gz', 'data.tar.xz', 'data.tar.zst')
    while offset < len(raw):
        if len(members) >= 3 or len(raw) - offset < 60:
            _deny()
        header = raw[offset:offset + 60]
        if header[58:] != b'`\n':
            _deny()
        try:
            name = header[:16].rstrip(b' ').decode('ascii', 'strict')
            if name.endswith('/'):
                name = name[:-1]
            # Parse bounded ar scalars only; none become filesystem authority.
            for part in (header[16:28], header[28:34], header[34:40]):
                if re.fullmatch(rb'[0-9]+', part.strip(b' ')) is None:
                    _deny()
            if re.fullmatch(rb'[0-7]+', header[40:48].strip(b' ')) is None:
                _deny()
            count = header[48:58].strip(b' ')
            if re.fullmatch(rb'[0-9]+', count) is None:
                _deny()
            size = int(count)
        except (UnicodeError, ValueError, OverflowError):
            _deny()
        index = len(members)
        if (index == 0 and name != 'debian-binary'
                or index == 1 and name not in control_names
                or index == 2 and name not in data_names):
            _deny()
        cap = 16 if index == 0 else maximum_control_bytes if index == 1 else maximum_data_bytes
        if not 1 <= size <= cap:
            _deny()
        start = offset + 60
        end = start + size
        if end > len(raw):
            _deny()
        if index == 0 and raw[start:end] != b'2.0\n':
            _deny()
        digest = hashlib.sha256(memoryview(raw)[start:end]).hexdigest()
        members.append(PublicDebMember(name, start, size, digest))
        if size % 2:
            if raw[end:end + 1] != b'\n':
                _deny()
            end += 1
        offset = end
    if len(members) != 3 or offset != len(raw):
        _deny()
    return UntrustedDebEnvelope(archive_observation, members[1], members[2])


def _tar_octal(field, *, empty=False):
    value = field.strip(b' \x00')
    if empty and not value:
        return 0
    if re.fullmatch(rb'[0-7]+', value) is None:
        _deny()
    return int(value, 8)


def _tar_ascii(field):
    value, separator, padding = field.partition(b'\x00')
    if separator and any(byte not in (0, 32) for byte in padding):
        _deny()
    try:
        return value.decode('ascii', 'strict')
    except UnicodeError:
        _deny()


def _checked_relation_rows(rows):
    if type(rows) is not tuple or len(rows) > 512:
        _deny()
    result = []
    seen = set()
    for row in rows:
        if (type(row) is not tuple or len(row) != 4 or any(type(value) is not str for value in row)
                or row[0] not in ('depends', 'pre-depends', 'conflicts', 'breaks')
                or re.fullmatch(r'[a-z0-9][a-z0-9+.-]{0,127}', row[1]) is None
                or row[2] not in ('', '<<', '<=', '=', '>=', '>>')
                or (not row[2] and row[3]) or row in seen):
            _deny()
        if row[2]:
            _split_public_debian_version(row[3])
        seen.add(row)
        result.append(PublicPackageRelation(*row))
    return tuple(sorted(result, key=lambda relation: (relation.kind, relation.package,
                                                     relation.operator, relation.version)))


def _control_fields(raw):
    try:
        text = raw.decode('utf-8', 'strict')
    except UnicodeError:
        _deny()
    if (not raw.endswith(b'\n') or any(ord(c) < 32 and c not in '\n\t' or ord(c) == 127 for c in text)):
        _deny()
    lines = text.split('\n')
    if len(lines) > 2048 or any(len(line) > 4096 for line in lines):
        _deny()
    fields = {}
    current = None
    ended = False
    for line in lines:
        if not line:
            ended = True
            continue
        if ended:
            _deny()  # Exactly one stanza, no hidden second identity.
        if line[0] in ' \t':
            if current is None:
                _deny()
            fields[current].append(line[1:])
            continue
        name, separator, value = line.partition(':')
        if (not separator or re.fullmatch(r'[A-Za-z][A-Za-z0-9-]{0,63}', name) is None
                or value and not value.startswith(' ')):
            _deny()
        current = name.lower()
        if current in fields or len(fields) >= 128:
            _deny()
        fields[current] = [value[1:] if value else '']
    return fields


def inspect_public_control_tar(raw, *, expected_package, expected_version,
                               expected_architecture, expected_relations,
                               maximum_tar_bytes, maximum_control_bytes,
                               maximum_member_bytes, maximum_members):
    """Inspect a strict POSIX ustar control subset; never extract/execute.

    GNU/PAX/long-name/sparse extensions, links, devices, non-flat paths, duplicate
    names and unexpected members deny. Script names may be observed, but script
    contents are never returned or run. Caller expectations and tar checksums
    do not authenticate package origin or grant installation/build authority.
    """
    if (type(raw) is not bytes or type(maximum_tar_bytes) is not int
            or not 1024 <= len(raw) <= maximum_tar_bytes <= MAX_INDEX_BYTES or len(raw) % 512
            or type(maximum_control_bytes) is not int or not 1 <= maximum_control_bytes <= 65536
            or type(maximum_member_bytes) is not int or not 1 <= maximum_member_bytes <= 1024 * 1024
            or type(maximum_members) is not int or not 1 <= maximum_members <= 64):
        _deny()
    expected = _record(expected_package, expected_version, expected_architecture,
                       'pool/public.deb', '1', '0' * 64)
    wanted_relations = _checked_relation_rows(expected_relations)
    allowed = {'control', 'md5sums', 'conffiles', 'triggers', 'shlibs', 'symbols',
               'preinst', 'postinst', 'prerm', 'postrm', 'config', 'templates', 'isinstallable'}
    scripts = {'preinst', 'postinst', 'prerm', 'postrm', 'config', 'isinstallable'}
    names = set()
    control = None
    offset = 0
    finished = False
    while offset < len(raw):
        header = raw[offset:offset + 512]
        if header == b'\x00' * 512:
            if offset + 1024 > len(raw) or any(memoryview(raw)[offset:]):
                _deny()
            finished = True
            break
        if len(names) >= maximum_members or header[257:263] != b'ustar\x00' or header[263:265] != b'00':
            _deny()
        if _tar_octal(header[148:156]) != sum(header[:148]) + 8 * 32 + sum(header[156:]):
            _deny()
        mode = _tar_octal(header[100:108])
        _tar_octal(header[108:116])
        _tar_octal(header[116:124])
        size = _tar_octal(header[124:136])
        _tar_octal(header[136:148])
        if (mode > 0o7777 or mode & 0o7000 or _tar_octal(header[329:337], empty=True)
                or _tar_octal(header[337:345], empty=True) or any(header[500:])):
            _deny()
        name, prefix = _tar_ascii(header[:100]), _tar_ascii(header[345:500])
        name = prefix + '/' + name if prefix else name
        if _tar_ascii(header[157:257]):
            _deny()
        kind = header[156:157]
        if kind == b'5':
            if name not in ('.', './') or size:
                _deny()
            name = '.'
        elif kind in (b'0', b'\x00'):
            if name.startswith('./'):
                name = name[2:]
            if name not in allowed or size > maximum_member_bytes:
                _deny()
        else:
            _deny()
        if name in names:
            _deny()
        names.add(name)
        start, end = offset + 512, offset + 512 + size
        padded = (end + 511) // 512 * 512
        if padded > len(raw) or any(memoryview(raw)[end:padded]):
            _deny()
        if name == 'control':
            if not 1 <= size <= maximum_control_bytes:
                _deny()
            control = raw[start:end]
        offset = padded
    if not finished or control is None:
        _deny()
    fields = _control_fields(control)
    for key, value in (('package', expected.package), ('version', expected.version),
                       ('architecture', expected.architecture)):
        if fields.get(key) != [value]:
            _deny()
    actual_rows = []
    for kind in ('depends', 'pre-depends', 'conflicts', 'breaks'):
        if kind in fields:
            for relation in _parse_public_relations(kind, fields[kind]):
                actual_rows.append((relation.kind, relation.package, relation.operator, relation.version))
    relations = _checked_relation_rows(tuple(actual_rows))
    if relations != wanted_relations:
        _deny()
    return UntrustedControlObservation(expected.package, expected.version, expected.architecture,
        relations, hashlib.sha256(control).hexdigest(), hashlib.sha256(raw).hexdigest(),
        tuple(sorted(names)), tuple(sorted(names & scripts)))


def inspect_public_deb_control(raw, *, expected_record, maximum_archive_bytes,
                               maximum_control_compressed_bytes, maximum_data_compressed_bytes,
                               maximum_control_tar_bytes, maximum_expansion_ratio,
                               decoder_memory_bytes, maximum_control_file_bytes,
                               maximum_control_member_bytes, maximum_control_members):
    """Bind exact archive bytes to supplied record and inner control identity.

    Supports only control.tar and the separately tested single-stream XZ helper.
    Other compression labels deny before codec invocation, with no autodetection
    or fallback. Data tar remains opaque: no extraction/install/SDK acceptance.
    Expected records are public observations, not enrolled signing authority.
    """
    if (type(expected_record) is not PackageArchiveRecord
            or expected_record.relations_supported is not True
            or type(expected_record.relations) is not tuple
            or len(expected_record.relations) > 512
            or any(type(relation) is not PublicPackageRelation for relation in expected_record.relations)
            or type(maximum_control_tar_bytes) is not int or not 1024 <= maximum_control_tar_bytes <= MAX_INDEX_BYTES
            or type(maximum_control_file_bytes) is not int or not 1 <= maximum_control_file_bytes <= 65536
            or type(maximum_control_member_bytes) is not int or not 1 <= maximum_control_member_bytes <= 1024 * 1024
            or type(maximum_control_members) is not int or not 1 <= maximum_control_members <= 64
            or type(maximum_expansion_ratio) is not int or not 1 <= maximum_expansion_ratio <= 1024
            or type(decoder_memory_bytes) is not int or not 1024 * 1024 <= decoder_memory_bytes <= 64 * 1024 * 1024):
        _deny()
    expected = _record(expected_record.package, expected_record.version, expected_record.architecture,
                       expected_record.filename, str(expected_record.archive_bytes)
                       if type(expected_record.archive_bytes) is int else '', expected_record.archive_sha256)
    rows = tuple((relation.kind, relation.package, relation.operator, relation.version)
                 for relation in expected_record.relations)
    checked = _checked_relation_rows(rows)
    rows = tuple((relation.kind, relation.package, relation.operator, relation.version) for relation in checked)
    envelope = inspect_public_deb_envelope(
        raw, expected_bytes=expected.archive_bytes, expected_sha256=expected.archive_sha256,
        maximum_archive_bytes=maximum_archive_bytes, maximum_control_bytes=maximum_control_compressed_bytes,
        maximum_data_bytes=maximum_data_compressed_bytes)
    member = envelope.control
    payload = raw[member.offset:member.offset + member.member_bytes]
    if member.name == 'control.tar':
        tar = payload
    elif member.name == 'control.tar.xz':
        tar = decompress_public_index_xz(payload, maximum_input_bytes=maximum_control_compressed_bytes,
            maximum_output_bytes=maximum_control_tar_bytes, maximum_expansion_ratio=maximum_expansion_ratio,
            decoder_memory_bytes=decoder_memory_bytes).payload
    else:
        _deny()
    control = inspect_public_control_tar(tar, expected_package=expected.package,
        expected_version=expected.version, expected_architecture=expected.architecture,
        expected_relations=rows, maximum_tar_bytes=maximum_control_tar_bytes,
        maximum_control_bytes=maximum_control_file_bytes,
        maximum_member_bytes=maximum_control_member_bytes, maximum_members=maximum_control_members)
    return UntrustedDebControlObservation(envelope, control)


def _portable_data_path(value):
    if type(value) is not str or not 1 <= len(value) <= 512:
        _deny()
    if value.startswith('./'):
        value = value[2:]
    parts = value.split('/')
    if not 1 <= len(parts) <= 32:
        _deny()
    devices = {'con', 'prn', 'aux', 'nul', 'conin$', 'conout$'} | {
        prefix + str(index) for prefix in ('com', 'lpt') for index in range(1, 10)}
    for part in parts:
        if (part in ('', '.', '..') or len(part) > 255 or part.endswith(('.', ' '))
                or re.fullmatch(r'[A-Za-z0-9_+.,@~=-]+', part) is None
                or part.lower().startswith('.wh.')
                or part.lower().split('.', 1)[0] in devices):
            _deny()
    return '/'.join(parts)


def inspect_public_data_tar(raw, *, allowed_prefixes, maximum_tar_bytes,
                            maximum_members, maximum_file_bytes,
                            maximum_total_file_bytes):
    """Inventory a bounded portable POSIX subset; never stage/extract/run.

    Prefixes are supplied public expectations, not authenticated filesystem
    permission. Regular files/directories only: links and GNU/PAX/sparse/device
    extensions deny until independently qualified. Reject case aliases and
    file/directory ancestor collisions in either order. Modes are observations,
    never applied; uid/gid/time, executable payloads and hooks never execute.
    """
    if (type(raw) is not bytes or type(maximum_tar_bytes) is not int
            or not 1024 <= len(raw) <= maximum_tar_bytes <= MAX_ARCHIVE_BYTES or len(raw) % 512
            or type(allowed_prefixes) is not tuple or not 1 <= len(allowed_prefixes) <= 32
            or type(maximum_members) is not int or not 1 <= maximum_members <= 4096
            or type(maximum_file_bytes) is not int or not 1 <= maximum_file_bytes <= 16 * 1024 * 1024
            or type(maximum_total_file_bytes) is not int
            or not 1 <= maximum_total_file_bytes <= MAX_ARCHIVE_BYTES):
        _deny()
    prefixes = tuple(_portable_data_path(value) for value in allowed_prefixes)
    if len({value.lower() for value in prefixes}) != len(prefixes):
        _deny()
    names = {}
    required_directories = set()
    spellings = {}
    members = []
    total = 0
    offset = 0
    finished = False
    while offset < len(raw):
        header = raw[offset:offset + 512]
        if header == b'\x00' * 512:
            if offset + 1024 > len(raw) or any(memoryview(raw)[offset:]):
                _deny()
            finished = True
            break
        if len(members) >= maximum_members or header[257:263] != b'ustar\x00' or header[263:265] != b'00':
            _deny()
        if _tar_octal(header[148:156]) != sum(header[:148]) + 8 * 32 + sum(header[156:]):
            _deny()
        mode = _tar_octal(header[100:108])
        _tar_octal(header[108:116])
        _tar_octal(header[116:124])
        size = _tar_octal(header[124:136])
        _tar_octal(header[136:148])
        if (mode > 0o7777 or mode & 0o7000 or _tar_octal(header[329:337], empty=True)
                or _tar_octal(header[337:345], empty=True) or any(header[500:])
                or _tar_ascii(header[157:257])):
            _deny()
        name, prefix = _tar_ascii(header[:100]), _tar_ascii(header[345:500])
        name = prefix + '/' + name if prefix else name
        kind = header[156:157]
        if kind == b'5':
            if size:
                _deny()
            path = '.' if name in ('.', './') else _portable_data_path(name[:-1] if name.endswith('/') else name)
            member_kind = 'directory'
        elif kind in (b'0', b'\x00'):
            path = _portable_data_path(name)
            if size > maximum_file_bytes or size > maximum_total_file_bytes - total or path in prefixes:
                _deny()
            total += size
            member_kind = 'file'
        else:
            _deny()
        if path != '.':
            within = any(path == allowed or path.startswith(allowed + '/') for allowed in prefixes)
            ancestor = member_kind == 'directory' and any(allowed.startswith(path + '/') for allowed in prefixes)
            if not within and not ancestor:
                _deny()
        key = path.lower()
        parts = path.split('/')
        for index in range(1, len(parts) + 1):
            spelling = '/'.join(parts[:index])
            folded = spelling.lower()
            if folded in spellings and spellings[folded] != spelling:
                _deny()
            spellings[folded] = spelling
        parents = ['/'.join(key.split('/')[:index]) for index in range(1, len(key.split('/')))]
        if (key in names or any(names.get(parent) == 'file' for parent in parents)
                or member_kind == 'file' and key in required_directories):
            _deny()
        names[key] = member_kind
        required_directories.update(parents)
        start, end = offset + 512, offset + 512 + size
        padded = (end + 511) // 512 * 512
        if padded > len(raw) or any(memoryview(raw)[end:padded]):
            _deny()
        members.append(PublicDataTarMember(path, member_kind, mode, start, size,
            hashlib.sha256(memoryview(raw)[start:end]).hexdigest()))
        offset = padded
    if not finished or not members:
        _deny()
    return UntrustedDataTarObservation(hashlib.sha256(raw).hexdigest(), tuple(members), total)


def inspect_public_deb_inventory(raw, *, expected_record, allowed_prefixes,
                                 maximum_archive_bytes, maximum_control_compressed_bytes,
                                 maximum_data_compressed_bytes, maximum_control_tar_bytes,
                                 maximum_data_tar_bytes, maximum_expansion_ratio,
                                 decoder_memory_bytes, maximum_control_file_bytes,
                                 maximum_control_member_bytes, maximum_control_members,
                                 maximum_data_file_bytes, maximum_data_members,
                                 maximum_total_file_bytes):
    """Inspect outer/control/data snapshots without extraction or admission.

    Only plain/XZ tar bodies are supported here. The XZ helper's 8MiB output
    ceiling still applies; larger or other-codec packages deny, never relax caps.
    Actual repository/package compatibility and authenticated origin are separate.
    """
    if (type(allowed_prefixes) is not tuple or not 1 <= len(allowed_prefixes) <= 32
            or type(maximum_data_tar_bytes) is not int or not 1024 <= maximum_data_tar_bytes <= MAX_ARCHIVE_BYTES
            or type(maximum_data_members) is not int or not 1 <= maximum_data_members <= 4096
            or type(maximum_data_file_bytes) is not int or not 1 <= maximum_data_file_bytes <= 16 * 1024 * 1024
            or type(maximum_total_file_bytes) is not int or not 1 <= maximum_total_file_bytes <= MAX_ARCHIVE_BYTES):
        _deny()
    prefixes = tuple(_portable_data_path(value) for value in allowed_prefixes)
    if len({value.lower() for value in prefixes}) != len(prefixes):
        _deny()
    package = inspect_public_deb_control(raw, expected_record=expected_record,
        maximum_archive_bytes=maximum_archive_bytes,
        maximum_control_compressed_bytes=maximum_control_compressed_bytes,
        maximum_data_compressed_bytes=maximum_data_compressed_bytes,
        maximum_control_tar_bytes=maximum_control_tar_bytes,
        maximum_expansion_ratio=maximum_expansion_ratio, decoder_memory_bytes=decoder_memory_bytes,
        maximum_control_file_bytes=maximum_control_file_bytes,
        maximum_control_member_bytes=maximum_control_member_bytes,
        maximum_control_members=maximum_control_members)
    member = package.envelope.data
    payload = raw[member.offset:member.offset + member.member_bytes]
    if member.name == 'data.tar':
        tar = payload
    elif member.name == 'data.tar.xz':
        tar = decompress_public_index_xz(payload, maximum_input_bytes=maximum_data_compressed_bytes,
            maximum_output_bytes=maximum_data_tar_bytes,
            maximum_expansion_ratio=maximum_expansion_ratio, decoder_memory_bytes=decoder_memory_bytes).payload
    else:
        _deny()
    data = inspect_public_data_tar(tar, allowed_prefixes=prefixes,
        maximum_tar_bytes=maximum_data_tar_bytes, maximum_members=maximum_data_members,
        maximum_file_bytes=maximum_data_file_bytes, maximum_total_file_bytes=maximum_total_file_bytes)
    return UntrustedDebInventory(package, data)


def merge_public_data_inventories(inventories, *, maximum_total_members, maximum_total_file_bytes):
    """Compare public observations, never authorize filesystem writes.

    Caller-constructed observations remain untrusted. This does not reauthenticate
    source tar bytes. Same-spelling/mode directories may be shared; regular files
    never overlap, even with equal hashes. Source indexes remain explicit.
    """
    if (type(inventories) is not tuple or not 1 <= len(inventories) <= 128
            or type(maximum_total_members) is not int or not 1 <= maximum_total_members <= 65536
            or type(maximum_total_file_bytes) is not int
            or not 1 <= maximum_total_file_bytes <= 512 * 1024 * 1024):
        _deny()
    names = {}
    spellings = {}
    parents_needed = set()
    merged = []
    sources = []
    total = 0
    count = 0
    for source, inventory in enumerate(inventories):
        if (type(inventory) is not UntrustedDataTarObservation or type(inventory.members) is not tuple
                or not inventory.members or type(inventory.tar_sha256) is not str
                or re.fullmatch(r'[a-f0-9]{64}', inventory.tar_sha256) is None
                or type(inventory.total_file_bytes) is not int):
            _deny()
        count += len(inventory.members)
        if count > maximum_total_members:
            _deny()
        sources.append(inventory.tar_sha256)
        source_total = 0
        local_names = set()
        for item in inventory.members:
            if (type(item) is not PublicDataTarMember or type(item.path) is not str or type(item.kind) is not str
                    or item.kind not in ('file', 'directory') or type(item.mode) is not int
                    or not 0 <= item.mode <= 0o777 or type(item.offset) is not int
                    or item.offset < 512 or item.offset % 512 or type(item.member_bytes) is not int
                    or not 0 <= item.member_bytes <= 16 * 1024 * 1024
                    or type(item.member_sha256) is not str
                    or re.fullmatch(r'[a-f0-9]{64}', item.member_sha256) is None):
                _deny()
            path = '.' if item.kind == 'directory' and item.path == '.' else _portable_data_path(item.path)
            if path != item.path:
                _deny()
            key = path.lower()
            if key in local_names:
                _deny()
            local_names.add(key)
            parts = path.split('/')
            for index in range(1, len(parts) + 1):
                spelling = '/'.join(parts[:index])
                folded = spelling.lower()
                if folded in spellings and spellings[folded] != spelling:
                    _deny()
                spellings[folded] = spelling
            parents = ['/'.join(parts[:index]).lower() for index in range(1, len(parts))]
            if any(names.get(parent, ('', 0))[0] == 'file' for parent in parents):
                _deny()
            if item.kind == 'directory':
                if item.member_bytes or item.member_sha256 != hashlib.sha256(b'').hexdigest():
                    _deny()
                if key in names:
                    if names[key] != ('directory', item.mode):
                        _deny()
                    continue
            else:
                if key in names or key in parents_needed or item.member_bytes > maximum_total_file_bytes - total:
                    _deny()
                source_total += item.member_bytes
                total += item.member_bytes
            names[key] = (item.kind, item.mode)
            parents_needed.update(parents)
            merged.append(PublicMergedMember(source, item))
        if source_total != inventory.total_file_bytes:
            _deny()
    return UntrustedMergedInventory(tuple(sources), tuple(merged), total)


def match_public_inventory_manifest(inventory, manifest_raw, *, maximum_manifest_bytes):
    """Exact canonical public bytes only, never enrollment or staging authority.

    No untrusted JSON is parsed. Build the one canonical expected representation
    from bounded typed observations and compare exact bytes. Duplicate fields,
    alternate numeric/string encodings, extra fields and source reordering cannot
    match. Caller-fabricated inventory/manifest pairs can still pass: independently
    admitted provenance and exact protected manifest enrollment remain mandatory.
    """
    if (type(inventory) is not UntrustedMergedInventory or type(manifest_raw) is not bytes
            or type(maximum_manifest_bytes) is not int
            or not 1 <= len(manifest_raw) <= maximum_manifest_bytes <= MAX_INDEX_BYTES
            or type(inventory.source_tar_sha256) is not tuple
            or not 1 <= len(inventory.source_tar_sha256) <= 128
            or any(type(value) is not str or re.fullmatch(r'[a-f0-9]{64}', value) is None
                   for value in inventory.source_tar_sha256)
            or type(inventory.members) is not tuple or not 1 <= len(inventory.members) <= 65536
            or type(inventory.total_file_bytes) is not int):
        _deny()
    members = []
    total = 0
    seen = set()
    for entry in inventory.members:
        if (type(entry) is not PublicMergedMember or type(entry.source_index) is not int
                or not 0 <= entry.source_index < len(inventory.source_tar_sha256)
                or type(entry.member) is not PublicDataTarMember):
            _deny()
        item = entry.member
        if (type(item.path) is not str or type(item.kind) is not str or item.kind not in ('file', 'directory')
                or type(item.mode) is not int or not 0 <= item.mode <= 0o777
                or type(item.offset) is not int or not 512 <= item.offset <= MAX_ARCHIVE_BYTES or item.offset % 512
                or type(item.member_bytes) is not int or not 0 <= item.member_bytes <= 16 * 1024 * 1024
                or item.offset + item.member_bytes > MAX_ARCHIVE_BYTES
                or type(item.member_sha256) is not str or re.fullmatch(r'[a-f0-9]{64}', item.member_sha256) is None):
            _deny()
        path = '.' if item.kind == 'directory' and item.path == '.' else _portable_data_path(item.path)
        if path != item.path or path.lower() in seen:
            _deny()
        seen.add(path.lower())
        if item.kind == 'directory':
            if item.member_bytes or item.member_sha256 != hashlib.sha256(b'').hexdigest():
                _deny()
        else:
            total += item.member_bytes
            if total > 512 * 1024 * 1024:
                _deny()
        members.append({'source_index': entry.source_index, 'path': item.path, 'kind': item.kind,
                        'mode': item.mode, 'offset': item.offset, 'bytes': item.member_bytes,
                        'sha256': item.member_sha256})
    if total != inventory.total_file_bytes:
        _deny()
    document = {'version': 1, 'source_tar_sha256': list(inventory.source_tar_sha256),
                'members': members, 'total_file_bytes': total}
    encoded = bytearray()
    try:
        encoder = json.JSONEncoder(sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)
        for chunk in encoder.iterencode(document):
            value = chunk.encode('ascii')
            if len(value) > maximum_manifest_bytes - len(encoded) - 1:
                _deny()
            encoded.extend(value)
        encoded.extend(b'\n')
        if manifest_raw != bytes(encoded):
            _deny()
        return UntrustedManifestComparison(hashlib.sha256(manifest_raw).hexdigest(),
            len(inventory.source_tar_sha256), len(inventory.members), total)
    except (ValueError, TypeError, UnicodeError, OverflowError):
        _deny()
    finally:
        encoded.clear()


def match_public_manifest_sources(inventory, manifest_raw, source_tars, *,
                                  maximum_manifest_bytes, maximum_total_source_bytes):
    """Bind supplied bytes to an untrusted manifest; never write or grant authority.

    This does not replace strict tar parsing or independently enrolled provenance.
    All sources and member ranges must match before returning one observation.
    """
    if (type(source_tars) is not tuple or not 1 <= len(source_tars) <= 128
            or type(maximum_total_source_bytes) is not int
            or not 1 <= maximum_total_source_bytes <= 512 * 1024 * 1024):
        _deny()
    total = 0
    for raw in source_tars:
        if type(raw) is not bytes or not 1024 <= len(raw) <= MAX_ARCHIVE_BYTES:
            _deny()
        total += len(raw)
        if total > maximum_total_source_bytes:
            _deny()
    comparison = match_public_inventory_manifest(inventory, manifest_raw,
        maximum_manifest_bytes=maximum_manifest_bytes)
    if len(source_tars) != len(inventory.source_tar_sha256):
        _deny()
    for raw, expected in zip(source_tars, inventory.source_tar_sha256):
        if hashlib.sha256(raw).hexdigest() != expected:
            _deny()
    for entry in inventory.members:
        item = entry.member
        raw = source_tars[entry.source_index]
        if item.offset > len(raw) or item.member_bytes > len(raw) - item.offset:
            _deny()
        observed = memoryview(raw)[item.offset:item.offset + item.member_bytes]
        if hashlib.sha256(observed).hexdigest() != item.member_sha256:
            _deny()
    return comparison


def inspect_public_manifest_source_chain(source_tars, manifest_raw, *, allowed_prefixes,
                                        maximum_manifest_bytes, maximum_total_source_bytes):
    """Rebuild complete strict inventories before exact public manifest matching.

    Fixed parser ceilings are diagnostic implementation bounds, not enrolled SDK
    policy. No caller-supplied inventory, skipped members, extraction or authority.
    """
    if (type(source_tars) is not tuple or not 1 <= len(source_tars) <= 128
            or type(manifest_raw) is not bytes or type(maximum_manifest_bytes) is not int
            or not 1 <= len(manifest_raw) <= maximum_manifest_bytes <= MAX_INDEX_BYTES
            or type(maximum_total_source_bytes) is not int
            or not 1 <= maximum_total_source_bytes <= 512 * 1024 * 1024):
        _deny()
    total = 0
    for raw in source_tars:
        if type(raw) is not bytes or not 1024 <= len(raw) <= MAX_ARCHIVE_BYTES:
            _deny()
        total += len(raw)
        if total > maximum_total_source_bytes:
            _deny()
    inventories = tuple(inspect_public_data_tar(raw, allowed_prefixes=allowed_prefixes,
        maximum_tar_bytes=MAX_ARCHIVE_BYTES, maximum_members=4096,
        maximum_file_bytes=16 * 1024 * 1024, maximum_total_file_bytes=MAX_ARCHIVE_BYTES)
        for raw in source_tars)
    merged = merge_public_data_inventories(inventories, maximum_total_members=65536,
        maximum_total_file_bytes=512 * 1024 * 1024)
    return match_public_manifest_sources(merged, manifest_raw, source_tars,
        maximum_manifest_bytes=maximum_manifest_bytes,
        maximum_total_source_bytes=maximum_total_source_bytes)
