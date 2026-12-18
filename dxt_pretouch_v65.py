"""Source-bound common-prefix stack footprint; no inferred mapping lifetime."""
from dxt_v65 import *
from contract_library_v64 import ProofCache
def main():
    blobs={n:(V64/'domains'/file).read_bytes() for n,file in [('151','original-151.bin'),('142','XCHG-142.bin'),('128','contextual-128.bin')]}
    assert len({b[:13] for b in blobs.values()})==1 and blobs['151'][:8]==bytes.fromhex('9c50e80000000058')
    z=dependency('z3');cache=ProofCache(O/'DXT/pretouch-cache',z);esp,offset=z.BitVecs('entry_ESP byte_offset',32)
    # PUSHFD, PUSH EAX, CALL next; the matching POP removes only the anchor
    # word from the live frame. It does not undo the earlier memory access.
    prefix_writes=[esp-4,esp-8,esp-12];new_rmw=esp-8;old_extra_push=esp-12
    def member(address,starts):return z.Or(*[address==base+n for base in starts for n in range(4)])
    proofs=[]
    for name,address in [('replacement-XCHG',new_rmw),('old-PUSH-ECX',old_extra_push)]:
        q=cache.equivalence(z.ULE(offset,3),z.Not(member(address+offset,prefix_writes)),dict(OS='Windows2000',image_sha256='ec026e082191b75b3ff2f00d3e9da0e43aea1dfd236fd846ecf1410f44beca36',helper_RVA=0x58a00,name=name,scope='Common-prefix stack byte geometry; legitimate helper entry and reached fallback'),paths=[z.BoolVal(True)]);assert q['normal_state_proved'];proofs.append(dict(name=name,proof=q))
    readable,writable,stable,ordinary=z.Bools('initial_readable initial_writable mapping_stable ordinary_RAM')
    # This is deliberately conditional: earlier access cannot establish later
    # permissions without a lifetime premise, and writes need readable RAM too.
    later_readable,later_writable=z.Bools('later_readable later_writable')
    domain=z.And(readable,writable,ordinary,stable,z.Implies(stable,z.And(later_readable==readable,later_writable==writable)))
    q=cache.equivalence(domain,z.Not(z.And(later_readable,later_writable)),dict(name='permission-composition',scope='Explicit stable mapping predicate, not a Windows certificate'),paths=[z.BoolVal(True)]);assert q['normal_state_proved']
    negative=cache.query(z.And(readable,writable,z.Not(stable),z.Not(later_writable)),dict(name='pretouch-without-lifetime-counterexample'));assert negative['status']=='sat'
    save('DXT/pretouch.json',dict(source_bodies=[dict(variant=n,sha256=__import__('hashlib').sha256(b).hexdigest()) for n,b in blobs.items()],prefix_hex=blobs['151'][:13].hex(),proofs=proofs,permission_composition=q,counterexample=negative,new_local_closure='Both changed stack operands lie in four-byte slots already written by the common entry prefix',remaining=['Legitimate entry and exclusion of middle entries','Mapping/read-write permission lifetime across guard/IAT accesses','Ordinary private RAM and COW phase','Fault context and restart','Asynchronous observers and memory XCHG ordering'],certified_bytes=0,integration_certificate=None))
    print('DXT common-prefix pre-touch geometry proved for 142 and 128')
if __name__=='__main__':main()
