import struct,unittest
from owned_transition_v60 import OwnedMemory
from perf_storage_objects_v59 import Memory
class Ownership(unittest.TestCase):
    def reader(self):
        ram=bytearray(0x10000);struct.pack_into('<I',ram,0x1000,0x2001);struct.pack_into('<I',ram,0x2004,0x3860);ram[0x3000:0x3004]=b'OWN!'
        r=OwnedMemory.__new__(OwnedMemory);r.data=ram;r.cr3=0x1000;r.pagefile=bytes(0x1000);r.used=[];r.database=0x5000
        class Physical:
            def read(self,va,n):return bytes(ram[va:va+n])
        r.kernel=Physical();struct.pack_into('<6I',ram,0x5000+3*24,0,0xc0000004,0,0x200,0x80,2);struct.pack_into('<6I',ram,0x5000+2*24,0,0xc0300000,0,0x10600,0x80,1);return r
    def test_owned(self):self.assertEqual(self.reader().read(0x1000,4),b'OWN!')
    def test_wrong_reverse_pte(self):
        r=self.reader();struct.pack_into('<I',r.data,0x5000+3*24+4,0xc0000008)
        with self.assertRaises(ValueError):r.read(0x1000,4)
    def test_wrong_table_frame(self):
        r=self.reader();struct.pack_into('<I',r.data,0x5000+3*24+20,5)
        with self.assertRaises(ValueError):r.read(0x1000,4)
    def test_wrong_owner_cr3(self):
        r=self.reader();struct.pack_into('<I',r.data,0x5000+2*24+20,4)
        with self.assertRaises(ValueError):r.read(0x1000,4)
    def test_wrong_reverse_pde(self):
        r=self.reader();struct.pack_into('<I',r.data,0x5000+2*24+4,0xc0300004)
        with self.assertRaises(ValueError):r.read(0x1000,4)
    def test_prototype_rejected(self):
        r=self.reader();struct.pack_into('<I',r.data,0x2004,0x3460)
        with self.assertRaises(ValueError):r.read(0x1000,4)
if __name__=='__main__':unittest.main()
