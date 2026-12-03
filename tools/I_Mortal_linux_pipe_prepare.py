"""Review-only handoff from a trusted factory to the Linux output owner."""
import io
import os
import stat
import time

from I_Mortal_linux_cgroup_transfer import validate_cgroup_transfer
from I_Mortal_linux_pipe_owner import LinuxPipeOwner


def _pipe_identity(fd):
    info = os.fstat(fd)
    return info.st_dev, info.st_ino, info.st_mode


def prepare_frozen_pipe_owner(directory, pidfd, events, kill, stdout, stderr):
    """Check a frozen handoff before accepting ownership of its descriptors.

    On failure the factory retains every handle and must clean up the tree.
    This function neither launches nor releases the child.
    """
    try:
        controls = (directory, pidfd, events, kill)
        streams = (stdout, stderr)
        if any(type(fd) is not int or fd < 3 for fd in controls) or any(
                type(stream) is not io.FileIO for stream in streams):
            raise ValueError()
        readers = tuple(io.FileIO.fileno(stream) for stream in streams)
        descriptors = (*controls, *readers)
        if min(readers) < 3 or len(set(descriptors)) != 6:
            raise ValueError()
        identities = tuple(_pipe_identity(fd) for fd in readers)
        if identities[0] == identities[1]:
            raise ValueError()
        transfer_identity = validate_cgroup_transfer(*descriptors)
        owner = LinuxPipeOwner(directory, pidfd, *streams, events_fd=events, kill_fd=kill)
        if tuple(io.FileIO.fileno(stream) for stream in streams) != readers:
            raise ValueError()
        if (validate_cgroup_transfer(*descriptors) != transfer_identity
                or tuple(_pipe_identity(fd) for fd in readers) != identities
                or owner.validate_pipes(readers) is not True):
            raise ValueError()
        return owner
    except (Exception, KeyboardInterrupt):
        raise ValueError('I_Mortal_LINUX_PIPE_PREPARATION_DENIED') from None


def prepare_frozen_conversation_owner(directory, pidfd, events, kill,
                                      request_writer, reply_reader, outcome_reader):
    """Prepare retirement ownership while the factory still owns the writer.

    The caller transfers only the controls and two readers on success.
    On failure the frozen factory retains all descriptors.
    """
    import fcntl

    try:
        controls = (directory, pidfd, events, kill)
        if (any(type(fd) is not int or fd < 3 for fd in controls)
                or len(set(controls)) != len(controls)
                or type(request_writer) is not int or request_writer < 3
                or request_writer in controls
                or type(reply_reader) is not io.FileIO
                or type(outcome_reader) is not io.FileIO):
            raise ValueError()
        readers = (reply_reader.fileno(), outcome_reader.fileno())
        if (any(fd < 3 or fd in controls for fd in readers)
                or request_writer in readers or readers[0] == readers[1]):
            raise ValueError()

        def sample(fd, access):
            info = os.fstat(fd)
            if (not stat.S_ISFIFO(info.st_mode) or info.st_uid != os.geteuid()
                    or fcntl.fcntl(fd, fcntl.F_GETFL) != access | os.O_NONBLOCK
                    or fcntl.fcntl(fd, fcntl.F_GETFD) != fcntl.FD_CLOEXEC
                    or os.readlink(f'/proc/self/fd/{fd}') != f'pipe:[{info.st_ino}]'):
                raise ValueError()
            return info.st_dev, info.st_ino

        def roles():
            return (sample(request_writer, os.O_WRONLY),
                    *(sample(fd, os.O_RDONLY) for fd in readers))

        before = roles()
        if len(set(before)) != 3:
            raise ValueError()
        owner = prepare_frozen_pipe_owner(
            directory, pidfd, events, kill, reply_reader, outcome_reader)
        if (reply_reader.fileno(), outcome_reader.fileno()) != readers or roles() != before:
            raise ValueError()
        return owner
    except (Exception, KeyboardInterrupt):
        raise ValueError('I_Mortal_LINUX_PIPE_PREPARATION_DENIED') from None


def prepare_frozen_conversation_release_owner(
        exchange, directory, pidfd, events, kill,
        request_writer, reply_reader, outcome_reader):
    """Transfer frozen handles and bind the release callback to that exchange."""
    from analysis_conversation_frame import AnalysisConversationExchange

    if type(exchange) is not AnalysisConversationExchange:
        raise ValueError('I_Mortal_LINUX_PIPE_PREPARATION_DENIED') from None
    owner = prepare_frozen_conversation_owner(
        directory, pidfd, events, kill, request_writer, reply_reader, outcome_reader)
    attempted = False

    async def retire_worker(candidate):
        nonlocal attempted
        if candidate is not exchange or attempted:
            return False
        attempted = True
        deadline = time.monotonic() + 1.5
        return owner.retire_and_reap(deadline) is True

    # The factory retains direct cleanup access if release is denied or aborted.
    return owner, retire_worker
