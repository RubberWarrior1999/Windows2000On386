"""Local regressions: union ownership, cycles, flags, SSA and relocation safety."""
import struct,unittest,sys
from active_helpers_v58 import dependency,R,read
from atomic_graph_v60 import union,strongly_connected,OUT
from native_restoration_v60 import engine,mapped,window_fields
from atomic_contracts_v60 import flags,step
sys.path.insert(0,str(R.parent/'superopt-shared-ssa-v58'))
from temporary_ssa import overwrite_before_observation
E,_=engine();pf=dependency('pefile');z=dependency('z3');cs=dependency('capstone')

def fixture(pages):
    blocks=[]
    for page,words in pages:
        words=list(words)
        if len(words)%2:words.append(0)
        blocks.append(struct.pack('<II',page,8+2*len(words))+struct.pack('<'+'H'*len(words),*words))
    entries=b''.join(blocks);raw=bytearray(0x4200);raw[:2]=b'MZ';struct.pack_into('<I',raw,0x3c,0x80);raw[0x80:0x84]=b'PE\0\0'
    struct.pack_into('<HHIIIHH',raw,0x84,0x14c,1,0,0,0,224,0x102);op=0x98;struct.pack_into('<H',raw,op,0x10b)
    for off,val in [(28,0x400000),(32,4096),(36,512),(56,0x5000),(60,512),(92,16)]:struct.pack_into('<I',raw,op+off,val)
    struct.pack_into('<II',raw,op+96+5*8,0x3000,len(entries));s=op+224;raw[s:s+8]=b'.data\0\0\0'
    struct.pack_into('<IIII',raw,s+8,0x4000,0x1000,0x4000,0x200);struct.pack_into('<I',raw,s+36,0xc0000040)
    raw[0x2200:0x2200+len(entries)]=entries;struct.pack_into('<I',raw,0x210,0x401234)
    return bytes(raw),pf.PE(data=bytes(raw),fast_load=True)

class Tests(unittest.TestCase):
    def test_nested_duplicate_adjacent_union(self):
        self.assertEqual(union([(10,30),(12,20),(10,30),(30,40),(45,50)]),[[10,40],[45,50]])
        self.assertEqual(union([]),[])
        with self.assertRaises(AssertionError):union([(4,4)])
    def test_cycle_group_and_external_predecessor(self):
        groups=strongly_connected(['a','b','c','d'],[('a','b'),('b','a'),('c','a'),('b','d')])
        self.assertEqual({frozenset(g) for g in groups},{frozenset('ab'),frozenset('c'),frozenset('d')})
    def test_shared_target_not_cycle(self):
        self.assertEqual(len(strongly_connected(['s1','s2','h'],[('s1','h'),('s2','h')])),3)
    def test_partial_kill_and_memory_observation(self):
        md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
        def check(code):return overwrite_before_observation('eax',[step(i,cs) for i in md.disasm(bytes.fromhex(code),0)])['proved']
        self.assertFalse(check('66b80100'));self.assertFalse(check('8901b800000000'));self.assertFalse(check('8bc8b800000000'));self.assertTrue(check('b800000000'))
    def test_decrement_counterexample_AF(self):
        m=z.BitVecVal(0,32);a=flags(z,m,z.BitVecVal(-1,32));b=flags(z,m,z.BitVecVal(1,32),True)
        self.assertTrue(z.is_true(z.simplify(a['AF']!=b['AF'])))
    def test_decrement_counterexample_CF(self):
        m=z.BitVecVal(0,32);a=flags(z,m,z.BitVecVal(-1,32));b=flags(z,m,z.BitVecVal(1,32),True)
        self.assertTrue(z.is_true(z.simplify(a['CF']!=b['CF'])))
    def test_increment_flags_identity(self):
        m=z.BitVec('m',32);one=z.BitVecVal(1,32);f=flags(z,m,one)
        self.assertEqual(str(z.simplify(f['CF'])),str(z.simplify(z.ULT(m+one,m))))
    def test_relocation_same_page_and_repack(self):
        raw,p=fixture([(0x1000,[0x3010,0]),(0x2000,[0,0])]);iv=E.inventory(p,raw);q=E.plan(iv,[],[0x1020,0x1024],[0x1020,0x1024])
        self.assertFalse(q['same_page_feasible']);self.assertTrue(q['repack_feasible']);out,_=E.apply(p,raw,iv,q,[],True)
        for delta in [0,65536,-65536,0x200000,-0x200000]:self.assertEqual(mapped(bytes(out),delta,E,pf),mapped(bytes(out),delta,E,pf,False))
    def test_relocation_duplicate_overlap_and_type(self):
        for words in [[0x3010,0x3010],[0x3010,0x3011],[0x4010,0]]:
            raw,p=fixture([(0x1000,words)])
            with self.assertRaises(E.RelocError):E.inventory(p,raw)
        raw,p=fixture([(0x1000,[0x3011,0])]);self.assertEqual(E.inventory(p,raw)['HIGHLOW'],[0x1011])
    def test_relocation_evidence_and_capacity(self):
        raw,p=fixture([(0x1000,[0x3010,0])]);iv=E.inventory(p,raw)
        with self.assertRaises(E.RelocError):E.plan(iv,[],[0x1020],[])
        self.assertFalse(E.plan(iv,[],[0x2000],[0x2000])['repack_feasible'])
    def test_partial_relocation_rejected(self):
        with self.assertRaises(E.RelocError):window_fields(E,[0x1010],0x1011,0x1020)
        with self.assertRaises(E.RelocError):window_fields(E,[0x1010],0x1000,0x1013)
        self.assertEqual(window_fields(E,[0x1010],0x1010,0x1014),{0x1010})
    def test_removed_slot_only_after_retirement(self):
        raw,p=fixture([(0x1000,[0x3010,0x3020])]);iv=E.inventory(p,raw)
        self.assertFalse(E.plan(iv,[],[0x1030],[0x1030])['same_page_feasible'])
        q=E.plan(iv,[0x1010],[0x1030],[0x1030]);out,_=E.apply(p,raw,iv,q,[])
        self.assertEqual(set(E.inventory(p,out)['HIGHLOW']),{0x1020,0x1030})

if __name__=='__main__':unittest.main()
