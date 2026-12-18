"""Regressions for DXT seed, inference limits and instrumentation identity."""
import json,struct,unittest
from contracts_v61 import OUT
from active_helpers_v58 import read,sha,dependency
from dxt_shared_v61 import candidate
import direct_386_backend as d

class DXTTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.inv,cls.helper,cls.image,cls.iat,cls.identity,cls.old,cls.new=candidate()
    def test_permanent_seed(self):
        self.assertEqual((len(self.old),len(self.new)),(151,142));self.assertEqual((OUT/'DXTMSFT/permanent-XCHG-142.bin').read_bytes(),self.new)
    def test_guard_and_recognized_path_identical(self):
        at=next(i.address-self.helper['start'] for i in d.MD.disasm(self.new,self.helper['start']) if i.mnemonic=='xchg')
        self.assertEqual(self.old[:at],self.new[:at]);self.assertGreater(at,120)
    def test_stack_exchange_not_short_register_form(self):
        ins=next(i for i in d.MD.disasm(self.new,self.helper['start']) if i.mnemonic=='xchg');self.assertEqual(ins.bytes.hex(),'870424');self.assertEqual(ins.size,3)
    def test_seed_does_not_certify_space(self):
        seed=read(OUT/'DXTMSFT/permanent-seed.json');self.assertEqual(seed['potential_bytes'],9);self.assertEqual(seed['certified_free_bytes'],0);self.assertIsNone(seed['integration_certificate']);self.assertTrue(seed['outside_new_candidate_budget'])
    def test_unmeasured_not_zero(self):
        rows=read(OUT/'DXTMSFT/consumers.json')['consumers'];self.assertEqual(len(rows),55);self.assertTrue(all(x['count'] is None for x in rows))
    def test_rom_privilege_and_source_binding(self):
        meta=read(OUT/'DXTMSFT/user-fault-ROM/experiment.json');self.assertEqual(meta['source_image_sha256'],self.helper['image_sha256']);self.assertEqual(meta['candidate_sha256'],sha(self.new));self.assertEqual(len(meta['cases']),20)
        results=read(OUT/'DXTMSFT/user-fault-results.json');self.assertTrue(results['passed']);self.assertEqual(len(results['rows']),5);self.assertEqual(results['integration_certificates'],0)
    def test_instrumented_call_and_relocation_binding(self):
        folder=OUT/'DXTMSFT/windows-frequency';meta=read(folder/'instrumentation.json');raw=(folder/'DXTMSFT.DLL').read_bytes();self.assertEqual(sha(raw),meta['instrumented_sha256']);pe=d.pefile.PE(data=raw)
        live_fixups={e.rva for b in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type==3}
        for item in meta['consumers']:
            site=item['RVA'];code=pe.get_data(site,6);self.assertEqual(code[0],0xe8);self.assertEqual(code[5],0x90);self.assertNotIn(site+2,live_fixups)
            wrapper=site+5+struct.unpack('<i',code[1:5])[0];ins=list(d.MD.disasm(pe.get_data(wrapper,48),wrapper));self.assertEqual([i.mnemonic for i in ins[:4]],['pushfd','push','call','pop'])
            self.assertEqual(ins[4].mnemonic,'sub');self.assertEqual(ins[4].operands[1].imm,ins[3].address)
            self.assertEqual(ins[5].mnemonic,'lock inc');self.assertEqual(ins[5].operands[0].mem.disp,meta['counter_RVA']+4*item['index'])
    def test_conditional_proofs_and_counterexample(self):
        z=dependency('z3');seed=read(OUT/'DXTMSFT/permanent-seed.json')
        for proof in seed['proofs']:
            from pathlib import Path
            raw=Path(proof['query']).read_bytes();self.assertEqual(sha(raw),proof['sha256']);s=z.Solver();s.add(z.parse_smt2_string(raw.decode()));self.assertEqual(str(s.check()),proof['result'])
        self.assertEqual([p['result'] for p in seed['proofs']],['unsat','sat','unsat'])

if __name__=='__main__':unittest.main()
