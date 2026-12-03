"""I_Mortal UNSELECTED Linux operator-only inactive public staging candidate.

No enrollment, production capability, SDK installation or activation is supplied.
A retained parent descriptor is filesystem access, never independent authority.
Partial output remains owned for quarantine/reconciliation; never auto-delete.
"""
from dataclasses import dataclass
import hashlib
import os
import re
import stat
import time
import repository_packages as packages

DENIED = 'REPOSITORY_STAGING_QUARANTINE_REQUIRED'

@dataclass(frozen=True)
class UntrustedStagedObservation:
    manifest_sha256: str
    root_device: int
    root_inode: int
    file_count: int
    file_bytes: int


def stage_public_sources(parent_fd, stage_name, source_tars, manifest_raw, *, allowed_prefixes):
    """Create only an inactive, nonexecutable public-data tree. No promotion.

    Fixed source/output ceiling 8 MiB, 256 inventory members, 15-second total
    monotonic budget. Ordinary synchronous IO is not interruptible: an external
    independently owned watchdog and filesystem isolation remain required.
    All files become 0400; directories 0500 after complete readback. No archive
    ownership/time/mode, links, scripts or executable permission is applied.
    """
    owned = []
    root_fd = None
    try:
        if (os.name != 'posix' or os.geteuid() == 0 or type(parent_fd) is not int
                or parent_fd < 0 or type(stage_name) is not str
                or re.fullmatch(r'[A-Za-z0-9_-]{1,64}', stage_name) is None
                or type(source_tars) is not tuple or not 1 <= len(source_tars) <= 16
                or any(type(raw) is not bytes for raw in source_tars)
                or sum(len(raw) for raw in source_tars) > 8 * 1024 * 1024):
            raise ValueError(DENIED)
        started = time.monotonic_ns()
        if type(started) is not int or started < 0:
            raise ValueError(DENIED)
        last = started
        def budget():
            nonlocal last
            current = time.monotonic_ns()
            if type(current) is not int or current < 0 or current < last or current - started >= 15_000_000_000:
                raise ValueError(DENIED)
            last = current
        def directory(fd, expected_device):
            info = os.fstat(fd)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) not in (0o700, 0o500)
                    or info.st_dev != expected_device or os.get_inheritable(fd)):
                raise ValueError(DENIED)
            return info
        parent = os.fstat(parent_fd)
        directory(parent_fd, parent.st_dev)
        observations = tuple(packages.inspect_public_data_tar(raw, allowed_prefixes=allowed_prefixes,
            maximum_tar_bytes=8 * 1024 * 1024, maximum_members=256,
            maximum_file_bytes=8 * 1024 * 1024, maximum_total_file_bytes=8 * 1024 * 1024)
            for raw in source_tars)
        merged = packages.merge_public_data_inventories(observations,
            maximum_total_members=256, maximum_total_file_bytes=8 * 1024 * 1024)
        matched = packages.match_public_manifest_sources(merged, manifest_raw, source_tars,
            maximum_manifest_bytes=1024 * 1024, maximum_total_source_bytes=8 * 1024 * 1024)
        budget()
        os.mkdir(stage_name, 0o700, dir_fd=parent_fd)
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        root_fd = os.open(stage_name, flags, dir_fd=parent_fd)
        owned.append(root_fd)
        root = directory(root_fd, parent.st_dev)
        if os.listdir(root_fd):
            raise ValueError(DENIED)
        directories = {'.': root_fd}
        identities = {'.': (root.st_dev, root.st_ino)}
        files = {}
        def ensure_directory(path):
            fd = root_fd
            parts = path.split('/') if path else []
            for index, part in enumerate(parts):
                key = '/'.join(parts[:index + 1])
                if key not in directories:
                    if len(directories) >= 256:
                        raise ValueError(DENIED)
                    budget()
                    os.mkdir(part, 0o700, dir_fd=fd)
                    child = os.open(part, flags, dir_fd=fd)
                    owned.append(child)
                    info = directory(child, root.st_dev)
                    directories[key] = child
                    identities[key] = (info.st_dev, info.st_ino)
                fd = directories[key]
            return fd
        for entry in merged.members:
            budget()
            item = entry.member
            if item.path == '.':
                continue
            if item.kind == 'directory':
                ensure_directory(item.path)
                continue
            parts = item.path.rsplit('/', 1)
            parent_path, name = parts if len(parts) == 2 else ('', parts[0])
            fd = ensure_directory(parent_path)
            output = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o600, dir_fd=fd)
            owned.append(output)
            data = memoryview(source_tars[entry.source_index])[item.offset:item.offset + item.member_bytes]
            position = 0
            while position < len(data):
                budget()
                written = os.write(output, data[position:position + 65536])
                if type(written) is not int or not 1 <= written <= min(65536, len(data) - position):
                    raise ValueError(DENIED)
                position += written
            os.fchmod(output, 0o400)
            os.fsync(output)
            info = os.fstat(output)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_dev != root.st_dev or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o400 or info.st_size != item.member_bytes):
                raise ValueError(DENIED)
            files[item.path] = (item, info.st_dev, info.st_ino)
            owned.remove(output)
            os.close(output)
        for path, fd in directories.items():
            budget()
            info = directory(fd, root.st_dev)
            if (info.st_dev, info.st_ino) != identities[path]:
                raise ValueError(DENIED)
            prefix = '' if path == '.' else path + '/'
            expected = {name[len(prefix):].split('/')[0] for name in set(directories) | set(files)
                        if name != path and name != '.' and name.startswith(prefix)}
            if set(os.listdir(fd)) != expected:
                raise ValueError(DENIED)
        for path, (item, device, inode) in files.items():
            parent_path, _, name = path.rpartition('/')
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=directories[parent_path or '.'])
            owned.append(fd)
            info = os.fstat(fd)
            if ((info.st_dev, info.st_ino, info.st_size, info.st_nlink, stat.S_IMODE(info.st_mode))
                    != (device, inode, item.member_bytes, 1, 0o400)):
                raise ValueError(DENIED)
            digest = hashlib.sha256()
            remaining = item.member_bytes
            while remaining:
                budget()
                block = os.read(fd, min(65536, remaining))
                if not block:
                    raise ValueError(DENIED)
                digest.update(block)
                remaining -= len(block)
            if os.read(fd, 1) or digest.hexdigest() != item.member_sha256:
                raise ValueError(DENIED)
            owned.remove(fd)
            os.close(fd)
        # Recheck names after readback and again after final permission/sync effects.
        def verify_names(required_mode=None):
            for path, fd in directories.items():
                budget()
                info = directory(fd, root.st_dev)
                if (info.st_dev, info.st_ino) != identities[path]:
                    raise ValueError(DENIED)
                if required_mode is not None and stat.S_IMODE(info.st_mode) != required_mode:
                    raise ValueError(DENIED)
                prefix = '' if path == '.' else path + '/'
                expected = {name[len(prefix):].split('/')[0] for name in set(directories) | set(files)
                            if name != path and name != '.' and name.startswith(prefix)}
                if set(os.listdir(fd)) != expected:
                    raise ValueError(DENIED)
                if path != '.':
                    parent_path, _, name = path.rpartition('/')
                    named = os.stat(name, dir_fd=directories[parent_path or '.'], follow_symlinks=False)
                    if not stat.S_ISDIR(named.st_mode) or (named.st_dev, named.st_ino) != identities[path]:
                        raise ValueError(DENIED)
            for path, (item, device, inode) in files.items():
                budget()
                parent_path, _, name = path.rpartition('/')
                named = os.stat(name, dir_fd=directories[parent_path or '.'], follow_symlinks=False)
                if (not stat.S_ISREG(named.st_mode) or named.st_uid != os.geteuid()
                        or (named.st_dev, named.st_ino, named.st_size, named.st_nlink, stat.S_IMODE(named.st_mode))
                        != (device, inode, item.member_bytes, 1, 0o400)):
                    raise ValueError(DENIED)
        verify_names()
        for fd in reversed(tuple(directories.values())):
            budget()
            os.fchmod(fd, 0o500)
            os.fsync(fd)
        budget()
        link = os.stat(stage_name, dir_fd=parent_fd, follow_symlinks=False)
        if (link.st_dev, link.st_ino) != (root.st_dev, root.st_ino):
            raise ValueError(DENIED)
        os.fsync(parent_fd)
        budget()
        verify_names(0o500)
        link = os.stat(stage_name, dir_fd=parent_fd, follow_symlinks=False)
        if (link.st_dev, link.st_ino) != (root.st_dev, root.st_ino):
            raise ValueError(DENIED)
        budget()
        return UntrustedStagedObservation(matched.manifest_sha256, root.st_dev, root.st_ino,
                                         len(files), merged.total_file_bytes)
    except Exception:
        raise ValueError(DENIED) from None
    finally:
        close_failed = False
        while owned:
            descriptor = owned.pop()
            try:
                os.close(descriptor)
            except OSError:
                close_failed = True
        if close_failed:
            raise ValueError(DENIED)


def inspect_retained_public_stage(parent_fd, stage_name, source_tars, manifest_raw,
                                  expected, *, allowed_prefixes):
    """Read-only restart observation, never clear quarantine or authorize reuse.

    Expected identity is public untrusted metadata, not enrollment. An independent
    durable attempt record and authority must authenticate it before any effect.
    No writes, synchronization, permission repair, rename, removal or activation.
    """
    owned = []
    try:
        if (os.name != 'posix' or os.geteuid() == 0 or type(parent_fd) is not int or parent_fd < 0
                or type(stage_name) is not str or re.fullmatch(r'[A-Za-z0-9_-]{1,64}', stage_name) is None
                or type(source_tars) is not tuple or not 1 <= len(source_tars) <= 16
                or any(type(raw) is not bytes for raw in source_tars)
                or sum(len(raw) for raw in source_tars) > 8 * 1024 * 1024
                or type(expected) is not UntrustedStagedObservation
                or type(expected.root_device) is not int or expected.root_device < 0
                or type(expected.root_inode) is not int or expected.root_inode <= 0
                or type(expected.file_count) is not int or not 0 <= expected.file_count <= 256
                or type(expected.file_bytes) is not int or not 0 <= expected.file_bytes <= 8 * 1024 * 1024
                or type(expected.manifest_sha256) is not str
                or re.fullmatch(r'[a-f0-9]{64}', expected.manifest_sha256) is None):
            raise ValueError(DENIED)
        started = time.monotonic_ns()
        if type(started) is not int or started < 0:
            raise ValueError(DENIED)
        last = started
        def budget():
            nonlocal last
            now = time.monotonic_ns()
            if type(now) is not int or now < last or now - started >= 15_000_000_000:
                raise ValueError(DENIED)
            last = now
        observations = tuple(packages.inspect_public_data_tar(raw, allowed_prefixes=allowed_prefixes,
            maximum_tar_bytes=8 * 1024 * 1024, maximum_members=256,
            maximum_file_bytes=8 * 1024 * 1024, maximum_total_file_bytes=8 * 1024 * 1024)
            for raw in source_tars)
        merged = packages.merge_public_data_inventories(observations,
            maximum_total_members=256, maximum_total_file_bytes=8 * 1024 * 1024)
        matched = packages.match_public_manifest_sources(merged, manifest_raw, source_tars,
            maximum_manifest_bytes=1024 * 1024, maximum_total_source_bytes=8 * 1024 * 1024)
        files = {entry.member.path: entry.member for entry in merged.members if entry.member.kind == 'file'}
        if (expected.manifest_sha256, expected.file_count, expected.file_bytes) != (
                matched.manifest_sha256, len(files), merged.total_file_bytes):
            raise ValueError(DENIED)
        paths = {'.'}
        for entry in merged.members:
            parts = entry.member.path.split('/')
            limit = len(parts) if entry.member.kind == 'directory' else len(parts) - 1
            paths.update('/'.join(parts[:index]) for index in range(1, limit + 1))
        if len(paths) > 256:
            raise ValueError(DENIED)
        parent = os.fstat(parent_fd)
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
                or stat.S_IMODE(parent.st_mode) not in (0o700, 0o500) or os.get_inheritable(parent_fd)):
            raise ValueError(DENIED)
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        budget()
        root_fd = os.open(stage_name, flags, dir_fd=parent_fd)
        owned.append(root_fd)
        directories = {'.': root_fd}
        identities = {}
        for path in sorted(paths, key=lambda value: (value.count('/'), value)):
            budget()
            if path != '.':
                parent_path, _, name = path.rpartition('/')
                fd = os.open(name, flags, dir_fd=directories[parent_path or '.'])
                owned.append(fd)
                directories[path] = fd
            fd = directories[path]
            info = os.fstat(fd)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_dev != parent.st_dev or stat.S_IMODE(info.st_mode) != 0o500
                    or os.get_inheritable(fd)):
                raise ValueError(DENIED)
            identities[path] = (info.st_dev, info.st_ino)
        if identities['.'] != (expected.root_device, expected.root_inode):
            raise ValueError(DENIED)
        file_identities = {}
        for path, item in files.items():
            budget()
            parent_path, _, name = path.rpartition('/')
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=directories[parent_path or '.'])
            owned.append(fd)
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_dev != parent.st_dev or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o400 or info.st_size != item.member_bytes
                    or os.get_inheritable(fd)):
                raise ValueError(DENIED)
            file_identities[path] = (info.st_dev, info.st_ino, info.st_size)
            digest = hashlib.sha256()
            remaining = item.member_bytes
            while remaining:
                budget()
                block = os.read(fd, min(65536, remaining))
                if not block:
                    raise ValueError(DENIED)
                digest.update(block)
                remaining -= len(block)
            if os.read(fd, 1) or digest.hexdigest() != item.member_sha256:
                raise ValueError(DENIED)
            owned.remove(fd)
            os.close(fd)
        for path, fd in directories.items():
            budget()
            prefix = '' if path == '.' else path + '/'
            children = {name[len(prefix):].split('/')[0] for name in paths | set(files)
                        if name != path and name != '.' and name.startswith(prefix)}
            if set(os.listdir(fd)) != children:
                raise ValueError(DENIED)
            parent_path, _, name = path.rpartition('/')
            named = os.stat(stage_name if path == '.' else name,
                dir_fd=parent_fd if path == '.' else directories[parent_path or '.'], follow_symlinks=False)
            if (not stat.S_ISDIR(named.st_mode) or named.st_uid != os.geteuid()
                    or stat.S_IMODE(named.st_mode) != 0o500
                    or (named.st_dev, named.st_ino) != identities[path]):
                raise ValueError(DENIED)
        for path, identity in file_identities.items():
            budget()
            parent_path, _, name = path.rpartition('/')
            named = os.stat(name, dir_fd=directories[parent_path or '.'], follow_symlinks=False)
            if (not stat.S_ISREG(named.st_mode) or named.st_uid != os.geteuid()
                    or named.st_nlink != 1 or stat.S_IMODE(named.st_mode) != 0o400
                    or (named.st_dev, named.st_ino, named.st_size) != identity):
                raise ValueError(DENIED)
        budget()
        return UntrustedStagedObservation(matched.manifest_sha256, *identities['.'], len(files), merged.total_file_bytes)
    except Exception:
        raise ValueError(DENIED) from None
    finally:
        failed = False
        while owned:
            fd = owned.pop()
            try:
                os.close(fd)
            except OSError:
                failed = True
        if failed:
            raise ValueError(DENIED)
