"""Remove encoder metadata from generated logo sizes; preserve raster chunks."""
import importlib.util
from pathlib import Path
import struct
import zlib

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('png_structure', ROOT / 'tools/release-hardening/png_structure.py')
png = importlib.util.module_from_spec(spec)
spec.loader.exec_module(png)


def normalize(raw):
    if raw[:8] != b'\x89PNG\r\n\x1a\n':
        raise ValueError('PNG_REQUIRED')
    output = raw[:8]
    offset = 8
    while offset < len(raw):
        if offset + 12 > len(raw):
            raise ValueError('PNG_CHUNK_BOUNDS')
        size = struct.unpack('>I', raw[offset:offset + 4])[0]
        end = offset + size + 12
        if end > len(raw):
            raise ValueError('PNG_CHUNK_BOUNDS')
        kind = raw[offset + 4:offset + 8]
        data = raw[offset + 8:end - 4]
        if zlib.crc32(kind + data) & 0xffffffff != struct.unpack('>I', raw[end - 4:end])[0]:
            raise ValueError('PNG_CRC_MISMATCH')
        if kind in (b'IHDR', b'IDAT', b'IEND', b'pHYs'):
            output += raw[offset:end]
        elif not kind[0] & 32:
            raise ValueError('UNREVIEWED_CRITICAL_PNG_CHUNK')
        offset = end
    png.inspect_png(output)
    return output


if __name__ == '__main__':
    count = 0
    for relative in ('components/apple/BrandAssets.xcassets', 'components/browser-extension/icons'):
        for path in (ROOT / relative).rglob('*.png'):
            if path.is_symlink():
                raise ValueError('LINKED_BRAND_ASSET_REJECTED')
            path.write_bytes(normalize(path.read_bytes()))
            count += 1
    print('NORMALIZED_BRAND_PNG_FILES', count)
