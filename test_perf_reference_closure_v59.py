import unittest
from types import SimpleNamespace as N
from perf_reference_closure_v59 import scan_pe
from portable_arithmetic_proofs_v56 import dependency

class RegionRootTests(unittest.TestCase):
    def scan(self,seed):
        image=N(sections=[N(Characteristics=0x20000000,VirtualAddress=0,Misc_VirtualSize=64,SizeOfRawData=64)],OPTIONAL_HEADER=N(AddressOfEntryPoint=16),parse_data_directories=lambda **kw:None)
        raw=bytearray(64);raw[16]=0xc3;raw[32:37]=bytes.fromhex('e9ebffffff')
        return scan_pe(image,raw,0x400000,[dict(id='function',start=16,end=17),dict(id='data',start=32,end=37)],[],dependency('capstone'),seed_regions=seed)
    def test_data_bytes_do_not_create_executable_roots(self):
        before=self.scan(True);after=self.scan(False)
        self.assertTrue(any(r['source_rva']==32 for r in before['references']))
        self.assertFalse(any(r['source_rva']==32 for r in after['references']))
        self.assertEqual(after['coverage']['decoded_instructions'],1)
    def test_absence_still_does_not_close_indirect_entries(self):
        self.assertFalse(self.scan(False)['coverage']['all_indirect_entries_closed'])

if __name__=='__main__':unittest.main()
