"""I_Mortal adversarial offline startup-inventory parser tests."""
import importlib.util
from pathlib import Path
import struct
import unittest
spec=importlib.util.spec_from_file_location('inventory',Path(__file__).with_name('elf_startup_inventory.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def fixture(tags=(),interpreter=None):
    data=bytearray(1024)
    ident=b'\x7fELF\x02\x01\x01'+b'\0'*9
    n=2+bool(interpreter)
    struct.pack_into('<16sHHIQQQIHHHHHH',data,0,ident,3,62,1,0,64,0,0,64,56,n,64,0,0)
    struct.pack_into('<IIQQQQQQ',data,64,1,5,0,0x400000,0,1024,1024,4096)
    dynamic=list(tags)+[(0,0)]
    struct.pack_into('<IIQQQQQQ',data,120,2,4,512,0x400200,0,len(dynamic)*16,len(dynamic)*16,8)
    for i,row in enumerate(dynamic):struct.pack_into('<qQ',data,512+i*16,*row)
    if interpreter:
        raw=interpreter.encode()+b'\0';data[800:800+len(raw)]=raw
        struct.pack_into('<IIQQQQQQ',data,176,3,4,800,0x400320,0,len(raw),len(raw),1)
    return bytes(data)

class InventoryTests(unittest.TestCase):
    def test_empty_dynamic_is_not_admission(self):
        row=m.inspect(fixture());self.assertFalse(row['production_admitted']);self.assertIsNone(row['dynamic_ifunc_symbols'])
    def test_initialization_arrays_and_function_are_inventory(self):
        row=m.inspect(fixture([(12,0x400100),(25,0x400300),(27,16),(32,0x400310),(33,8)]))
        self.assertTrue(row['init_function_present']);self.assertEqual(row['init_array_slots'],2);self.assertEqual(row['preinit_array_slots'],1)
    def test_known_interpreter(self):
        self.assertEqual(m.inspect(fixture(interpreter='/lib64/ld-linux-x86-64.so.2'))['interpreter'],'/lib64/ld-linux-x86-64.so.2')
    def test_unreviewed_interpreter_rejected(self):
        with self.assertRaisesRegex(ValueError,'INTERPRETER_UNREVIEWED'):m.inspect(fixture(interpreter='/tmp/loader'))
    def test_truncated_program_table(self):
        with self.assertRaises(ValueError):m.inspect(fixture()[:100])
    def test_dynamic_out_of_bounds(self):
        data=bytearray(fixture());struct.pack_into('<Q',data,120+8,1020)
        with self.assertRaises(ValueError):m.inspect(bytes(data))
    def test_duplicate_array_size(self):
        with self.assertRaisesRegex(ValueError,'DUPLICATE'):m.inspect(fixture([(25,0x400300),(27,8),(27,16)]))
    def test_unpaired_array(self):
        with self.assertRaisesRegex(ValueError,'INIT_ARRAY_INVALID'):m.inspect(fixture([(25,0x400300)]))
    def test_array_outside_load(self):
        with self.assertRaisesRegex(ValueError,'VIRTUAL_RANGE'):m.inspect(fixture([(25,0x900000),(27,8)]))
    def test_nonzero_data_after_dynamic_null(self):
        with self.assertRaisesRegex(ValueError,'TRAILING'):m.inspect(fixture([(0,0),(12,0x400100)]))
    def test_needed_path_injection(self):
        data=bytearray(fixture([(5,0x400300),(10,32),(1,0)]));data[768:780]=b'../evil.so\0\0'
        with self.assertRaisesRegex(ValueError,'NEEDED_INVALID'):m.inspect(bytes(data))
    def test_needed_name(self):
        data=bytearray(fixture([(5,0x400300),(10,32),(1,0)]));data[768:780]=b'libsafe.so\0\0'
        self.assertEqual(m.inspect(bytes(data))['needed'],['libsafe.so'])
    def test_symbol_section_out_of_bounds(self):
        data=bytearray(fixture());struct.pack_into('<Q',data,40,960);struct.pack_into('<H',data,60,1)
        struct.pack_into('<IIQQQQIIQQ',data,960,0,11,0,0,1000,48,0,0,8,24)
        with self.assertRaises(ValueError):m.inspect(bytes(data))
    def test_ifunc_and_irelative_counts(self):
        data=bytearray(fixture());struct.pack_into('<Q',data,40,832);struct.pack_into('<H',data,60,2)
        struct.pack_into('<IIQQQQIIQQ',data,832,0,11,0,0,960,24,0,0,8,24)
        struct.pack_into('<IIQQQQIIQQ',data,896,0,4,0,0,984,24,0,0,8,24)
        data[964]=10;struct.pack_into('<Q',data,992,37)
        row=m.inspect(bytes(data));self.assertEqual(row['dynamic_ifunc_symbols'],1);self.assertEqual(row['irelative_relocations'],1)

if __name__=='__main__':unittest.main()
