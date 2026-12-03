"""Packet framing for an already authenticated conversation inspection channel."""

import array
import asyncio
import hmac
import math
import os
import socket
import stat
import struct


_HEADER = struct.Struct('!8s16sI')
_REQUEST_MAGIC = b'IMAINQ01'
_DECISION_MAGIC = b'IMAINR01'
_REQUEST_LIMIT = 32768
_DECISION_LIMIT = 1024
_CREDENTIALS = struct.Struct('=iII')


def _deny():
    raise ValueError('ANALYSIS_INSPECTION_PACKET_INVALID') from None


def _check_nonce(nonce):
    if type(nonce) is not bytes or len(nonce) != 16 or nonce == bytes(16):
        _deny()


def _check_peer(peer):
    if (type(peer) is not tuple or len(peer) != 3
            or any(type(value) is not int for value in peer)
            or not 0 < peer[0] < 2 ** 31
            or any(not 0 <= value < 2 ** 32 for value in peer[1:])):
        _deny()


def _socket_identity(channel):
    if (type(channel) is not socket.socket or channel.family != socket.AF_UNIX
            or channel.fileno() < 3 or channel.getblocking() or channel.get_inheritable()
            or channel.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET
            or channel.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 0
            or channel.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) != 1):
        _deny()
    descriptor = channel.fileno()
    metadata = os.fstat(descriptor)
    if not stat.S_ISSOCK(metadata.st_mode):
        _deny()
    return descriptor, metadata.st_dev, metadata.st_ino


def _send_packet(channel, packet):
    # The Python socket object's cached mode may lag the kernel file status.
    if channel.send(packet, socket.MSG_NOSIGNAL | socket.MSG_DONTWAIT) != len(packet):
        _deny()


def enroll_inspection_decision_receiver(channel, *, expected_creator, expected_peer):
    """Pin the launcher-created channel and its distinct message-sender identity."""
    check = _enroll_socket(channel, expected_creator, expected_peer)

    def receive(*, expected_nonce):
        check()
        decision = receive_inspection_decision(
            channel, expected_peer=expected_peer, expected_nonce=expected_nonce)
        check()
        return decision

    return receive


def enroll_inspection_request_receiver(channel, *, expected_creator, expected_peer):
    """Receive one authenticated request on a launcher-enrolled socket."""
    check = _enroll_socket(channel, expected_creator, expected_peer)
    return _request_receiver(channel, expected_peer, check)


def _request_receiver(channel, expected_peer, check):
    used = False

    def receive():
        nonlocal used
        if used:
            _deny()
        check()
        try:
            packet = _receive_packet(channel, expected_peer, _REQUEST_LIMIT)
        except BlockingIOError:
            raise
        except Exception:
            used = True
            raise
        used = True
        check()
        return decode_inspection_request(packet)

    return receive


def enroll_inspection_responder(channel, *, expected_creator, expected_peer, deadline):
    """Return an inspector-side receive port with a one-use decision sender."""
    loop = asyncio.get_running_loop()
    if type(deadline) not in (int, float) or not math.isfinite(deadline):
        _deny()
    check = _enroll_socket(channel, expected_creator, expected_peer)
    receive = _request_receiver(channel, expected_peer, check)
    descriptor = channel.fileno()
    started = False

    async def request():
        nonlocal started
        if started or asyncio.get_running_loop() is not loop or loop.time() >= deadline:
            _deny()
        started = True
        async with asyncio.timeout_at(deadline):
            await _wait_readable(loop, descriptor)
            if loop.time() >= deadline:
                _deny()
            nonce, wire = receive()
        sent = False

        def respond(decision):
            nonlocal sent
            if sent or asyncio.get_running_loop() is not loop or loop.time() >= deadline:
                _deny()
            sent = True
            packet = encode_inspection_decision(nonce, decision)
            check()
            if loop.time() >= deadline:
                _deny()
            _send_packet(channel, packet)
            check()

        return wire, respond

    return request


async def _wait_readable(loop, descriptor):
    ready = loop.create_future()

    def readable():
        if not ready.done():
            ready.set_result(None)

    loop.add_reader(descriptor, readable)
    try:
        await ready
    finally:
        loop.remove_reader(descriptor)


def _enroll_socket(channel, expected_creator, expected_peer):
    _check_peer(expected_creator)
    _check_peer(expected_peer)
    identity = _socket_identity(channel)
    # Linux can autobind an unnamed sender when SO_PASSCRED is enabled.
    # Require an unnamed pair at enrollment, then recheck its kernel identity.
    if channel.getsockname() != '' or channel.getpeername() != '':
        _deny()

    def check():
        if (_socket_identity(channel) != identity
                or channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                      _CREDENTIALS.size) != _CREDENTIALS.pack(*expected_creator)):
            _deny()

    check()
    return check


def enroll_inspection_exchange(channel, *, expected_creator, expected_peer, deadline):
    """Return a one-use async inspection port; the launcher owns channel teardown."""
    loop = asyncio.get_running_loop()
    if type(deadline) not in (int, float) or not math.isfinite(deadline):
        _deny()
    check = _enroll_socket(channel, expected_creator, expected_peer)
    descriptor = channel.fileno()
    used = False

    async def inspect(wire):
        nonlocal used
        if used or asyncio.get_running_loop() is not loop or loop.time() >= deadline:
            _deny()
        used = True
        nonce = os.urandom(16)
        packet = encode_inspection_request(nonce, wire)
        check()
        if loop.time() >= deadline:
            _deny()
        _send_packet(channel, packet)
        async with asyncio.timeout_at(deadline):
            await _wait_readable(loop, descriptor)
            check()
            if loop.time() >= deadline:
                _deny()
            decision = receive_inspection_decision(
                channel, expected_peer=expected_peer, expected_nonce=nonce)
            check()
            if loop.time() >= deadline:
                _deny()
            return decision

    return inspect


def _encode(magic, nonce, payload, limit):
    _check_nonce(nonce)
    if type(payload) is not bytes or not 1 <= len(payload) <= limit:
        _deny()
    return _HEADER.pack(magic, nonce, len(payload)) + payload


def _decode(packet, magic, limit):
    if (type(packet) is not bytes
            or not _HEADER.size < len(packet) <= _HEADER.size + limit):
        _deny()
    kind, nonce, length = _HEADER.unpack_from(packet)
    _check_nonce(nonce)
    if kind != magic or length != len(packet) - _HEADER.size:
        _deny()
    return nonce, packet[_HEADER.size:]


def encode_inspection_request(nonce, wire):
    """Wrap the canonical inspection record with a fresh broker nonce."""
    return _encode(_REQUEST_MAGIC, nonce, wire, _REQUEST_LIMIT)


def decode_inspection_request(packet):
    """Return the request nonce and wire for the inspection decoder."""
    return _decode(packet, _REQUEST_MAGIC, _REQUEST_LIMIT)


def encode_inspection_decision(nonce, wire):
    """Wrap a decision using the nonce retained from the accepted request."""
    return _encode(_DECISION_MAGIC, nonce, wire, _DECISION_LIMIT)


def decode_inspection_decision(packet, *, expected_nonce):
    """Return decision bytes only for the broker's outstanding nonce."""
    _check_nonce(expected_nonce)
    nonce, wire = _decode(packet, _DECISION_MAGIC, _DECISION_LIMIT)
    if not hmac.compare_digest(nonce, expected_nonce):
        _deny()
    return wire


def receive_inspection_decision(channel, *, expected_peer, expected_nonce):
    """Read one decision from the broker's enrolled Linux seqpacket socket.

    The owner supplies the launcher-pinned PID, UID and GID. It retains
    responsibility for readiness, the deadline and retiring the channel.
    """
    _check_nonce(expected_nonce)
    _check_peer(expected_peer)
    _socket_identity(channel)
    packet = _receive_packet(channel, expected_peer, _DECISION_LIMIT)
    return decode_inspection_decision(packet, expected_nonce=expected_nonce)


def _receive_packet(channel, expected_peer, limit):
    packet, controls, flags, _ = channel.recvmsg(
        _HEADER.size + limit, socket.CMSG_SPACE(_CREDENTIALS.size),
        socket.MSG_CMSG_CLOEXEC | socket.MSG_DONTWAIT)
    peer = None
    valid = not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
    for level, kind, data in controls:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            rights = array.array('i')
            rights.frombytes(data[:len(data) - len(data) % rights.itemsize])
            for descriptor in rights:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            valid = False
        elif (level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS
              and len(data) == _CREDENTIALS.size and peer is None):
            peer = _CREDENTIALS.unpack(data)
        else:
            valid = False
    if not valid or peer != expected_peer:
        _deny()
    return packet
