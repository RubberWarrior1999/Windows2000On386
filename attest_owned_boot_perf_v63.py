"""Extend the old fingerprint check with the same source-bound NT5 owned reader."""
import argparse,inspect,json
from perf_storage_v59 import R,OUT as STORE,sha
from owned_transition_v60 import OwnedMemory
from perf_storage_objects_v59 import Memory
import attest_running_kernel_v59 as previous

def main(label):
    assert label.startswith('perf-v63-') and all(c.isalnum() or c=='-' for c in label)
    runtime=R/'reports'/label;result=json.loads((runtime/'result.json').read_text());ram=(runtime/'guest-ram.bin').read_bytes();root=int(result['CR3'],16);kernel=Memory(ram,root)
    pf=(STORE/'windows'/label.removeprefix('perf-')/'PAGEFILE.raw').read_bytes();rejected=[];owned=None
    for proc in result['processes']:
        ep=int(proc['eprocess'],16);reader_root=kernel.d(ep+0x18)
        try:
            candidate=OwnedMemory(ram,reader_root,pf,root,eprocess=ep)
            assert candidate.read(int(result['kernel_base'],16),2)==b'MZ';owned=candidate;break
        except (ValueError,AssertionError) as exc:rejected.append(dict(process=proc['name'],CR3=reader_root,reason=str(exc)))
    assert owned is not None
    code=inspect.getsource(previous.main);assert code.count("'kernel-patch-fingerprints.json'")==1;code=code.replace("'kernel-patch-fingerprints.json'","'kernel-patch-fingerprints-owned.json'")
    scope=dict(previous.__dict__,Memory=lambda data,cr3:owned);exec(compile(code,'v63-owned-kernel-fingerprints','exec'),scope);scope['main'](label)
    path=runtime/'kernel-patch-fingerprints-owned.json';data=json.loads(path.read_text());data.update(scope='Shared kernel fingerprints read in the explicitly identified process CR3. Present pages, bounded single pagefile index0 software PTEs, and reverse-chain-checked transition frames from the exact NT5 kernel. Fingerprints do not certify execution of every helper or stability.',reader_CR3=reader_root,reader_EPROCESS=ep,rejected_directory_owners=rejected,PAGEFILE_SHA256=__import__('hashlib').sha256(pf).hexdigest(),ownership_reads=[x for x in owned.used if isinstance(x,dict)],reader_SHA256=sha(__import__('owned_transition_v60').__file__))
    path.write_text(json.dumps(data,indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('label');main(p.parse_args().label)
