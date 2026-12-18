"""Active-image search with retained CFG known-bit preconditions and cache."""
import argparse,hashlib,json,time,uuid
from pathlib import Path
from perf_storage_v59 import R,sha
import synth_x86_perf_v61 as engine
engine.OUT=R/'reports/performance-v62'
from semantic_cache_perf_v62 import Cache
from search_priority_perf_v62 import install
from portable_division_audit_v57 import graphs
import arithmetic_knownbits_v56 as known
OUT=engine.OUT
ALLOWED={'mov','movzx','movsx','lea','add','sub','and','or','xor','not','neg','inc','dec','shl','sal','shr','sar','rol','ror','imul','cmp','test','nop','xchg'}
def analyze(row,budget=40):
    start=time.monotonic();gs,raw=graphs(row['path']);assert hashlib.sha256(raw).hexdigest()==row['sha256'];found=[];attempts=0;contexts=0;facts=[]
    for g in gs:
        if g['mode']!=32:continue
        incoming,fixed=known.solve_blocks(g['blocks'],g['successors'],g['roots']);runs=[]
        for at,block in g['blocks'].items():
            state=incoming.get(at,known.TOP);chunk=[];entry=state
            for i in block+[None]:
                supported=i is not None and i.mnemonic in ALLOWED and not(i.mnemonic!='lea' and any(o.type==3 for o in i.operands)) and i.address not in g['bad'] and not any(b in g['fixups'] for b in range(i.address,i.address+i.size))
                if supported:
                    if not chunk:entry=state
                    chunk.append(i)
                else:
                    if len(chunk)>=2:runs.append((list(chunk),entry))
                    chunk=[]
                if i is not None:state=known.TOP if any(b in g['fixups'] for b in range(i.address,i.address+i.size)) else known.transfer(i,state)
        runs.sort(key=lambda p:(-int(any(i.mnemonic=='neg' for i in p[0]) and any(i.mnemonic=='and' for i in p[0])),-len(p[0]),p[0][0].address))
        for chunk,state in runs:
            if attempts>=budget:break
            if not 2<=len(chunk)<=64:continue
            blob=b''.join(bytes(i.bytes) for i in chunk);attempts+=1
            try:result=engine.search(blob,seconds=1.2,max_candidates=192)
            except (ValueError,AssertionError,engine.z.Z3Exception):continue
            pre=[];prefix=b'';known_constants={}
            for name,(value,mask) in zip(known.GPRS,state):
                if mask and name!='esp':pre.append((engine.INITIAL['regs'][name]&mask)==value)
                if mask==0xffffffff and name!='esp':prefix+=engine.s.d.asm('mov '+name+','+str(value),0);known_constants[name]=value
            # Cross-block facts are conditional until all entries are closed.
            conditional=[]
            if prefix and fixed['complete']:
                contexts+=1;condition=engine.z.And(*pre)
                try:
                    derived=engine.search(prefix+blob,seconds=.5,max_candidates=64)
                    for alt in derived['alternatives']:
                        new=bytes.fromhex(alt['new'])
                        if len(new)>len(blob):continue
                        proof=engine.prove(blob,new,precondition=condition)
                        if proof['proved']:conditional.append(dict(new=alt['new'],proof=proof,all_entry_precondition_proved=False))
                except (ValueError,AssertionError,engine.z.Z3Exception):pass
            if result['alternatives'] or conditional:
                found.append(dict(image_SHA256=row['sha256'],module=row['module'],RVA=chunk[0].address,original=blob.hex(),assembly=[i.mnemonic+' '+i.op_str for i in chunk],unconditional=result['alternatives'],conditional=conditional,known_constants=known_constants,known_bits=list(state),CFG_fixed_point=fixed,unknown_indirect_jumps=len(g['unknown']),all_reachable_entries_proved=False,memory_fault_and_async_contract=False,integration=False))
        facts.append(dict(mode=g['mode'],fixed_point=fixed,unknown_indirect_jumps=len(g['unknown'])))
    return dict(source=row,attempts=attempts,conditional_contexts=contexts,sites=found,CFG=facts,seconds=time.monotonic()-start)
def main():
    install();parser=argparse.ArgumentParser();parser.add_argument('--modules',nargs='*',default=['kernel32.dll','ntdll.dll','user32.dll']);parser.add_argument('--budget',type=int,default=40);args=parser.parse_args();folder=OUT/'active-synthesis';folder.mkdir(exist_ok=True);cache=Cache(OUT/'semantic-cache.sqlite');engine.prove=cache.prove
    try:
        inv=json.loads((OUT/'active-inventory.json').read_text())
        for row in inv['images']:
            if row['module'] not in args.modules:continue
            target=folder/(row['module']+'.json')
            if target.exists():continue
            report=analyze(row,args.budget);target.write_text(json.dumps(report,indent=2));print(row['module'],report['attempts'],len(report['sites']),flush=True)
        receipts=OUT/'search-receipts';receipts.mkdir(exist_ok=True)
        report=dict(hits=cache.hits,misses=cache.misses,modules=args.modules,budget=args.budget,scope='Generic register math only; no entry, memory, frequency or integration certificates')
        (receipts/(uuid.uuid4().hex+'.json')).write_text(json.dumps(report,indent=2))
        # Earlier cache-progress files were per invocation. Retain their last
        # snapshot, and do not present a new invocation as a cumulative total.
        legacy=OUT/'cache-progress.json';archive=receipts/'legacy-last-snapshot.json'
        if legacy.exists() and not archive.exists():archive.write_bytes(legacy.read_bytes())
        report['counter_scope']='THIS_INVOCATION_ONLY';legacy.write_text(json.dumps(report,indent=2))
    finally:engine.prove=cache.original;cache.close()
if __name__=='__main__':main()
