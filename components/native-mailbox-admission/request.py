"""I_Mortal public first-frame decoder; no stream reader or authority."""
import struct
from imortal_custody.common import CustodyDenied,strict_json
from .receiver import _binding


def read_public_frame(*,read_owned,current):
    """Trusted-controller mechanics only; current must perform real admission.

    Reads exactly four prefix bytes then at most the declared public body.
    Never requests subsequent bytes. Every borrowed chunk is cleared.
    """
    prefix=body=None
    def exact(count):
        out=bytearray(count);offset=0;success=False
        try:
            while offset<count:
                if current() is not True:raise ValueError()
                chunk=read_owned(count-offset)
                try:
                    if type(chunk) is not bytearray or not 1<=len(chunk)<=count-offset:raise ValueError()
                    out[offset:offset+len(chunk)]=chunk;offset+=len(chunk)
                finally:
                    if type(chunk) is bytearray:chunk[:]=b'\0'*len(chunk)
                if current() is not True:raise ValueError()
            success=True;return out
        finally:
            if not success:out[:]=b'\0'*len(out)
    try:
        if not callable(read_owned) or not callable(current):raise ValueError()
        prefix=exact(4);size=struct.unpack('!I',prefix)[0]
        if not 1<=size<=65536:raise ValueError()
        body=exact(size)
        return prefix+body  # Owned public frame; caller clears after decoding.
    except Exception:raise CustodyDenied('NATIVE_MAILBOX_PUBLIC_FRAME_READ_DENIED') from None
    finally:
        for value in (prefix,body):
            if type(value) is bytearray:value[:]=b'\0'*len(value)


def decode_request_frame(frame,*,origin,release,verifier):
    """Decode exactly one public frame supplied by the measured controller.

    The controller must bound its own stream read and retain any subsequent
    bytes separately. Success is only metadata, never permission to read secrets.
    """
    try:
        if type(frame) not in (bytes,bytearray) or not 5<=len(frame)<=65540:raise ValueError()
        size=struct.unpack('!I',frame[:4])[0]
        if not 1<=size<=65536 or len(frame)!=size+4:raise ValueError()
        value=strict_json(frame[4:].decode('utf-8'))
        if (type(value) is not dict or set(value)!={'protocol','binding'}
                or value['protocol']!='imortal-mailbox-attestation-request-v1'):raise ValueError()
        return _binding(value['binding'],origin,release,verifier)
    except Exception:raise CustodyDenied('NATIVE_MAILBOX_PUBLIC_REQUEST_REJECTED') from None
