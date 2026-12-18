"""Reject unsupported paging states while recovering bounded private records."""
import struct,unittest
from decode_sfc_trace_pagefile_v59 import PagedMemory

class Paging(unittest.TestCase):
    def reader(self,pte):
        ram=bytearray(0x6000);struct.pack_into('<I',ram,0x1000,0x2001);struct.pack_into('<I',ram,0x2000+4,pte);ram[0x3000:0x3004]=b'RAM!';pf=bytearray(0x6000);pf[0x4000:0x4004]=b'PAGE';return PagedMemory(ram,0x1000,pf)
    def test_present(self):self.assertEqual(self.reader(0x3001).read(0x1000,4),b'RAM!')
    def test_private_pagefile(self):self.assertEqual(self.reader(0x4080).read(0x1000,4),b'PAGE')
    def test_transition_rejected(self):
        with self.assertRaises(ValueError):self.reader(0x3860).read(0x1000,4)
    def test_prototype_rejected(self):
        with self.assertRaises(ValueError):self.reader(0x4460).read(0x1000,4)
    def test_other_pagefile_rejected(self):
        with self.assertRaises(ValueError):self.reader(0x4082).read(0x1000,4)
    def test_backing_bounds(self):
        with self.assertRaises(ValueError):self.reader(0x9080).read(0x1000,4)
    def test_zero_pagefile_offset_rejected(self):
        with self.assertRaises(ValueError):self.reader(0x80).read(0x1000,4)

class ForensicSeparation(unittest.TestCase):
    def reader(self,pte):
        from inspect_sfc_init_forensics_v59 import ForensicMemory
        strict=Paging().reader(pte)
        return ForensicMemory(strict.data,strict.cr3,strict.pagefile)
    def test_explicit_transition_is_diagnostic(self):
        r=self.reader(0x3860);self.assertEqual(r.read(0x1000,4),b'RAM!');self.assertEqual(r.used[-1]['kind'],'TRANSITION_FORENSIC_NOT_CERTIFIED')
        with self.assertRaises(ValueError):Paging().reader(0x3860).read(0x1000,4)
    def test_prototype_still_rejected(self):
        with self.assertRaises(ValueError):self.reader(0x3460).read(0x1000,4)
    def test_transition_bounds(self):
        with self.assertRaises(ValueError):self.reader(0x9860).read(0x1000,4)
    def test_virtual_bounds(self):
        for va,n in [(-1,4),(0x1000,-1),(0xffffffff,2)]:
            with self.assertRaises(ValueError):self.reader(0x3860).read(va,n)
    def test_cross_page_cannot_invent_next_page(self):
        with self.assertRaises(ValueError):self.reader(0x3860).read(0x1ffe,4)

if __name__=='__main__':unittest.main()
