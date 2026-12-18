import tempfile,unittest,concurrent.futures
from pathlib import Path
from dxt_v64_common import dependency
from contract_library_v64 import ProofCache,closure,space_ledger,publish

def concurrent_publish(args):
    path,raw=args
    for _ in range(8):publish(path,raw)
    return Path(path).read_bytes()==raw

class Contracts(unittest.TestCase):
    def test_vacuity_and_cache_isolation(self):
        z=dependency('z3');x=z.BitVec('x',32)
        with tempfile.TemporaryDirectory() as tmp:
            c=ProofCache(tmp,z);identity=dict(OS='fixture',image_sha256='a'*64,CPU='386',mode=32,observables='full_GPR_flags')
            bad=c.equivalence(z.And(x==0,x!=0),x!=x,identity,paths=[z.BoolVal(True)])
            self.assertEqual(bad['domain']['status'],'unsat');self.assertFalse(bad['normal_state_proved']);self.assertIsNone(bad['equivalence'])
            good=c.equivalence(z.BoolVal(True),x!=x,identity,paths=[x==0,x!=0]);self.assertTrue(good['normal_state_proved'])
            before=c.metrics['solved'];again=c.equivalence(z.BoolVal(True),x!=x,identity,paths=[x==0,x!=0]);self.assertTrue(again['normal_state_proved']);self.assertEqual(before,c.metrics['solved'])
            c.equivalence(z.BoolVal(True),x!=x,dict(identity,CPU='486'));self.assertGreater(c.metrics['solved'],before)
            uncovered=c.equivalence(z.BoolVal(True),x!=x,identity,paths=[x==0]);self.assertFalse(uncovered['normal_state_proved'])

    def test_no_circular_capacity(self):
        r=closure(dict(a=dict(established=True,requires=['b']),b=dict(established=True,requires=['a']),c=dict(established=True,requires=[])))
        self.assertEqual(r['closed'],['c']);self.assertEqual(r['cycles'],[['a','b']])

    def test_overlapping_alternatives_not_added(self):
        base=dict(OS='fixture',image_sha256='b'*64,build='1')
        r=space_ledger([dict(base,interval=[142,151]),dict(base,interval=[128,151])])[0]
        self.assertEqual(r['potential']['bytes'],23);self.assertEqual(r['certified']['bytes'],0)

    def test_atomic_concurrent_publish_and_corruption(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'content';raw=b'Windows CAS regression\x00'*1000
            with concurrent.futures.ProcessPoolExecutor(max_workers=8) as pool:
                self.assertTrue(all(pool.map(concurrent_publish,[(str(path),raw)]*16)))
            self.assertEqual(path.read_bytes(),raw)
            with self.assertRaises(ValueError):publish(path,b'conflicting content')
            self.assertEqual(list(Path(tmp).glob('.publish-*')),[])

    def test_unknown_retry_does_not_repeat_decisive_proofs(self):
        z=dependency('z3')
        class SolverProxy:
            def __init__(self):self.real=z.Solver();self.timeout=0
            def set(self,timeout):self.timeout=timeout;self.real.set(timeout=timeout)
            def add(self,*args):return self.real.add(*args)
            def to_smt2(self):return self.real.to_smt2()
            def check(self):return z.unknown if self.timeout<10 else self.real.check()
            def model(self):return self.real.model()
            def reason_unknown(self):return 'deterministic budget fixture'
        class ZProxy:
            Solver=SolverProxy
            def __getattr__(self,name):return getattr(z,name)
        with tempfile.TemporaryDirectory() as tmp:
            cache=ProofCache(tmp,ZProxy());identity={'fixture':'UNKNOWN lifecycle, not an architectural theorem'}
            for formula,answer in [(z.BoolVal(True),'sat'),(z.BoolVal(False),'unsat')]:
                self.assertEqual(cache.query(formula,identity,1)['status'],'unknown')
                self.assertEqual(cache.query(formula,identity,10)['status'],answer)
                solved=cache.metrics['solved']
                self.assertEqual(cache.query(formula,identity,100)['status'],answer)
                self.assertEqual(cache.metrics['solved'],solved)
            self.assertEqual(cache.metrics['unknown_retried'],2)

if __name__=='__main__':unittest.main()
