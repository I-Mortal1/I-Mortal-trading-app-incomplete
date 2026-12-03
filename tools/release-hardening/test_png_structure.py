import importlib.util,struct,unittest,zlib
from pathlib import Path
spec=importlib.util.spec_from_file_location('png',Path(__file__).with_name('png_structure.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
def chunk(kind,data=b''):
 return struct.pack('>I',len(data))+kind+data+struct.pack('>I',zlib.crc32(kind+data)&0xffffffff)
def png(*,data=b'\0\0\0\0',extra=b'',stream=None,width=1,height=1,color=2):
 return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',width,height,8,color,0,0,0))+extra+chunk(b'IDAT',zlib.compress(data) if stream is None else stream)+chunk(b'IEND')
class Tests(unittest.TestCase):
 def test_normal_rgb_and_rgba(self):
  for raw in (png(),png(data=b'\0'*5,color=6)):
   result=m.inspect_png(raw);self.assertTrue(result['structure_verified']);self.assertFalse(result['universal_secret_absence_proven'])
 def test_crc_and_truncation(self):
  for raw in (png()[:-1],png()[:20]+bytes([png()[20]^1])+png()[21:]):
   with self.assertRaises(ValueError):m.inspect_png(raw)
 def test_text_and_unknown_chunks_are_rejected(self):
  for kind in (b'tEXt',b'zTXt',b'iTXt',b'abCD'):
   with self.assertRaisesRegex(ValueError,'PNG_UNREVIEWED_CHUNK'):m.inspect_png(png(extra=chunk(kind,b'SENSITIVE_TEST_CANARY')))
 def test_no_trailing_or_concatenated_compressed_stream(self):
  for raw in (png()+b'payload',png(stream=zlib.compress(b'\0'*4)+zlib.compress(b'payload'))):
   with self.assertRaises(ValueError):m.inspect_png(raw)
 def test_invalid_or_truncated_deflate(self):
  for stream in (b'not-deflate',zlib.compress(b'\0'*4)[:-1]):
   with self.assertRaises(ValueError):m.inspect_png(png(stream=stream))
 def test_expansion_and_dimensions_are_bounded(self):
  for raw in (png(data=b'\0'*100000),png(width=8192,height=8192),png(width=0)):
   with self.assertRaises(ValueError):m.inspect_png(raw)
 def test_filter_bytes_checked(self):
  with self.assertRaisesRegex(ValueError,'PNG_FILTER_INVALID'):m.inspect_png(png(data=b'\5\0\0\0'))
 def test_header_and_physical_chunk_order(self):
  physical=chunk(b'pHYs',struct.pack('>IIB',1000,1000,1))
  self.assertTrue(m.inspect_png(png(extra=physical))['structure_verified'])
  for raw in (png(extra=physical+physical),png(extra=chunk(b'IHDR',b'x'*13))):
   with self.assertRaises(ValueError):m.inspect_png(raw)
if __name__=='__main__':unittest.main()
