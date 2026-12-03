"""I_Mortal byte-only public resource import; no archive extraction or I/O.

Trusted initialization only, never a request/model tool. Package approval,
secret inspection and platform resource loading are independent requirements.
"""
import struct
from preview_manifest import parse_public_manifest,MAX_MANIFEST
from preview_adapter import PublicPreviewAdapter,MAX_PACK
MAGIC=b'I_Mortal_UI_V001'
HEADER=struct.Struct('!16sI')
MAX_BUNDLE=HEADER.size+MAX_MANIFEST+MAX_PACK

def decode_public_bundle(raw):
    try:
        if type(raw) is not bytes or not HEADER.size<len(raw)<=MAX_BUNDLE:raise ValueError()
        magic,length=HEADER.unpack_from(raw)
        if magic!=MAGIC or not 1<=length<=MAX_MANIFEST or HEADER.size+length>len(raw):raise ValueError()
        end=HEADER.size+length
        manifest=parse_public_manifest(raw[HEADER.size:end])
        if end+manifest.total_bytes!=len(raw):raise ValueError()
        pack=[];offset=end
        for pin in manifest.entries:
            data=raw[offset:offset+pin.size];offset+=pin.size
            pack.append((pin.name,pin.size,pin.sha256,data))
        return PublicPreviewAdapter(tuple(pack))
    except Exception:raise ValueError('PUBLIC_PREVIEW_BUNDLE_INVALID') from None
