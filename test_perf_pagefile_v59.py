import hashlib,struct,unittest
from perf_pagefile_v59 import Snapshot,Unavailable,KERNEL
class Tests(unittest.TestCase):
    def setUp(self):
        self.ram=bytearray(0x6000);self.file=bytearray(0x4000);struct.pack_into('<I',self.ram,0x1000,0x2003);struct.pack_into('<I',self.ram,0x2000,0x3003);struct.pack_into('<I',self.ram,0x2004,0x1080);self.ram[0x3ffe:0x4000]=b'AB';self.file[0x1000:0x1002]=b'CD'
    def snapshot(self,**kw):
        args=dict(kernel_SHA256=KERNEL,RAM_SHA256=hashlib.sha256(self.ram).hexdigest(),pagefile_SHA256={0:hashlib.sha256(self.file).hexdigest()},capture_id='test-only');args.update(kw);return Snapshot(self.ram,{0:self.file},**args)
    def test_cross_page_mixed_backing(self):self.assertEqual(self.snapshot().read(0x1000,4094,4),b'ABCD')
    def test_foreign_kernel(self):
        with self.assertRaises(Unavailable):self.snapshot(kernel_SHA256='0'*64)
    def test_stale_ram(self):
        with self.assertRaises(Unavailable):self.snapshot(RAM_SHA256='0'*64)
    def test_stale_pagefile(self):
        with self.assertRaises(Unavailable):self.snapshot(pagefile_SHA256={0:'0'*64})
    def test_unsupported_pte_classes(self):
        for pte in [0,0x1000|0x400,0x1000|0x800,0x1002,0x9000]:
            struct.pack_into('<I',self.ram,0x2004,pte)
            with self.assertRaises(Unavailable):self.snapshot().read(0x1000,0x1000,1)
    def test_large_page_and_missing_pde(self):
        for pde in [0,0x83]:
            struct.pack_into('<I',self.ram,0x1000,pde)
            with self.assertRaises(Unavailable):self.snapshot().read(0x1000,0,1)
    def test_wrap(self):
        with self.assertRaises(Unavailable):self.snapshot().read(0x1000,0xffffffff,2)
    def test_missing_ram(self):
        struct.pack_into('<I',self.ram,0x2000,0x6003)
        with self.assertRaises(Unavailable):self.snapshot().read(0x1000,0,1)
if __name__=='__main__':unittest.main()
