"""Bounded RGB/RGBA PNG structure inspection, never a steganography/key proof."""
import hashlib
import struct
import zlib


def inspect_png(raw):
    if type(raw) is not bytes or len(raw)>8*1024*1024:
        raise ValueError('BOUNDED_PNG_REQUIRED')
    if raw[:8]!=b'\x89PNG\r\n\x1a\n':raise ValueError('PNG_SIGNATURE_REQUIRED')
    pos=8;chunks=[];compressed=[];header=None;physical=False;ended=False
    while pos<len(raw):
        if len(chunks)>=1024 or pos+12>len(raw):raise ValueError('PNG_CHUNK_BOUNDS')
        size=struct.unpack('>I',raw[pos:pos+4])[0];kind=raw[pos+4:pos+8]
        if size>len(raw)-pos-12:raise ValueError('PNG_CHUNK_BOUNDS')
        data=raw[pos+8:pos+8+size];crc=struct.unpack('>I',raw[pos+8+size:pos+12+size])[0]
        if zlib.crc32(kind+data)&0xffffffff!=crc:raise ValueError('PNG_CRC_MISMATCH')
        if header is None and kind!=b'IHDR':raise ValueError('PNG_HEADER_REQUIRED')
        if kind==b'IHDR':
            if header is not None or size!=13:raise ValueError('PNG_HEADER_REQUIRED')
            width,height,bits,color,compression,filtering,interlace=struct.unpack('>IIBBBBB',data)
            if not (1<=width<=8192 and 1<=height<=8192 and bits==8 and color in (2,6)
                    and compression==filtering==interlace==0):raise ValueError('PNG_PROFILE_NOT_REVIEWED')
            stride=width*(3 if color==2 else 4)+1;expected=stride*height
            if expected>32*1024*1024:raise ValueError('PNG_RASTER_BOUNDS')
            header=(width,height,color,stride,expected)
        elif kind==b'pHYs':
            if physical or compressed or size!=9 or data[-1] not in (0,1):raise ValueError('PNG_PHYSICAL_PROFILE_INVALID')
            physical=True
        elif kind==b'IDAT':compressed.append(data)
        elif kind==b'IEND':
            if size or not compressed:raise ValueError('PNG_END_INVALID')
            ended=True
        else:raise ValueError('PNG_UNREVIEWED_CHUNK')
        chunks.append({'type':kind.decode('ascii'),'bytes':size});pos+=size+12
        if ended:break
    if not ended or pos!=len(raw):raise ValueError('PNG_END_OR_TRAILING_DATA_INVALID')
    decoder=zlib.decompressobj()
    try:raster=decoder.decompress(b''.join(compressed),header[4]+1)
    except zlib.error:raise ValueError('PNG_DEFLATE_INVALID') from None
    if len(raster)!=header[4] or not decoder.eof or decoder.unconsumed_tail or decoder.unused_data:
        raise ValueError('PNG_DEFLATE_OR_SIZE_INVALID')
    if any(raster[row*header[3]]>4 for row in range(header[1])):raise ValueError('PNG_FILTER_INVALID')
    return {'scope':'bounded-png-structure-not-secret-absence','sha256':hashlib.sha256(raw).hexdigest(),
        'width':header[0],'height':header[1],'raster_bytes':len(raster),'chunks':chunks,
        'text_metadata_present':False,'trailing_data_present':False,'structure_verified':True,
        'universal_secret_absence_proven':False,'pixel_steganography_checked':False}
