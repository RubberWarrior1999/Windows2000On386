"""Read-only permutation discovery, prioritizing locally proved atomic detours."""
import argparse,collections,hashlib,json
from pathlib import Path
from portable_division_audit_v57 import graphs
import portable_permutations_v57 as p
from arithmetic_knownbits_v56 import ALIASES,GPRS

def reg(i,o):
    if o.type!=1:return None
    alias=ALIASES.get(i.reg_name(o.reg))
    return GPRS[alias[0]] if alias and alias[1]==0 and o.size in [2,4] else None

def run(binary,output,detours=None):
    gs,raw=graphs(binary);sha=hashlib.sha256(raw).hexdigest();local=json.loads(Path(detours).read_text()) if detours else None
    if local:assert local['source_sha256']==sha,'Local detour coordinates must match this exact source hash'
    result=[];statistics=[]
    for graph in gs:
        ins=graph['ins'];owners=collections.defaultdict(set)
        # Intraprocedural reachability; direct call targets are separate roots.
        for root in graph['roots']:
            pending=[root];seen=set()
            while pending:
                at=pending.pop()
                if at in seen or at not in ins or at!=root and at in graph['roots']:continue
                seen.add(at);owners[at].add(root);i=ins[at]
                if i.mnemonic.startswith(('ret','iret')) or i.mnemonic in ['hlt','int','int3','ljmp']:continue
                if i.mnemonic.startswith(('j','loop')) and len(i.operands)==1 and i.operands[0].type==2:pending.append(i.operands[0].imm)
                if i.mnemonic!='jmp':pending.append(at+i.size)
        atomic=collections.defaultdict(list);verified_detours=[]
        for site in (local or {}).get('atomic_detours',[]):
            if site.get('segment')!=graph['segment']:continue
            at=site['site'];i=ins.get(at)
            if i is None:continue
            if site['activation']=='conditional-original-opcode':assert bytes(i.bytes).hex()==site['original_hex']
            elif site['activation']=='static-JMP':assert i.mnemonic=='jmp' and i.operands[0].type==2 and i.operands[0].imm==site['helper']
            else:raise ValueError('Unknown activation evidence')
            verified_detours.append(site)
            for root in owners[at]:atomic[root].append(site)
        native=collections.defaultdict(list)
        for at,i in ins.items():
            if 'xadd' in i.mnemonic or 'cmpxchg' in i.mnemonic:
                for root in owners[at]:native[root].append(at)
        visited=set()
        for start in sorted(ins):
            if start in graph['bad']:continue
            state={r:r for r in p.g.GPRS};window=[];at=start;width=None
            for length in range(8):
                i=ins.get(at)
                if i is None or i.mnemonic not in ['mov','xchg'] or len(i.operands)!=2:break
                a,b=i.operands;dst,src=reg(i,a),reg(i,b)
                if not dst or not src or dst in ['esp','ebp'] or a.size!=b.size:break
                bits=a.size*8
                if width is not None and width!=bits:break
                width=bits
                if any(x in graph['fixups'] for x in range(at,at+i.size)):break
                if i.mnemonic=='mov':state[dst]=state[src]
                else:state[dst],state[src]=state[src],state[dst]
                window.append(i);at+=i.size
                if len(window)<3:continue
                for temp in [None,*p.g.GPRS]:
                    if temp in ['esp','ebp']:continue
                    # A clobbered temporary is usable only if overwritten before
                    # any read, memory access, exception barrier or control edge.
                    if temp:
                        pc=at;dead=False
                        for n in range(16):
                            j=ins.get(pc)
                            if j is None or j.mnemonic.startswith(('j','call','ret','loop')) or any(o.type==3 for o in j.operands):break
                            try:reads,writes=j.regs_access()
                            except Exception:break
                            names=lambda regs:{GPRS[ALIASES[j.reg_name(r)][0]] for r in regs if j.reg_name(r) in ALIASES}
                            if temp in names(reads):break
                            if temp in names(writes):
                                # A partial write is not a whole-register kill.
                                dead=any(o.type==1 and reg(j,o)==temp and o.size*8>=width for o in j.operands[:1]);break
                            pc+=j.size
                        if not dead:continue
                    mapping={r:v for r,v in state.items() if r!=temp and r!=v}
                    if not mapping or set(mapping)!=set(mapping.values()):continue
                    key=(start,at,temp)
                    if key in visited:continue
                    visited.add(key);generated=p.generate(mapping,width,graph['mode'],temp,max_variants=24)
                    original=b''.join(bytes(j.bytes) for j in window);compact=min(generated['candidates'],key=lambda x:(x['bytes'],x['instructions']))
                    if compact['bytes']>=len(original):continue
                    function_roots=sorted(owners[start]);sites=[s for r in function_roots for s in atomic[r]]
                    result.append(dict(segment=graph['segment'],start=start,end=at,file_offset=graph['file_offset'](start),original_hex=original.hex(),
                        original_bytes=len(original),cycles=generated['cycles'],mapping=mapping,dead_temporary=temp,width=width,mode=graph['mode'],
                        compact=compact,potential_local_bytes=len(original)-compact['bytes'],function_roots=function_roots,
                        ambiguous_function_ownership=len(function_roots)!=1,atomic_detours=sites,native_atomic_sites=sorted({s for r in function_roots for s in native[r]}),
                        priority='LOCAL_ATOMIC_DETOUR_FUNCTION' if sites else 'NATIVE_ATOMIC_CONTEXT' if any(native[r] for r in function_roots) else 'OTHER',
                        internal_declared_entries=[j.address for j in window[1:] if j.address in graph['roots']],
                        entry_closure=False,all_paths_proved=False,certified_free_bytes=0,reused_bytes=0,CPU_cost=None,
                        status='READ_ONLY_DISCOVERY_REQUIRES_LOCAL_SMT_ENTRIES_FAULTS_AND_COSTS',integration_approved=False))
        statistics.append(dict(format=graph['format'],segment=graph['segment'],rooted_instructions=len(ins),function_roots=len(graph['roots']),
            locally_verified_detour_sites=len(verified_detours),functions_with_detours=len(atomic),unresolved_indirect_transfers=len(graph['unknown'])))
    result.sort(key=lambda r:(r['priority']!='LOCAL_ATOMIC_DETOUR_FUNCTION',r['priority']!='NATIVE_ATOMIC_CONTEXT',-r['potential_local_bytes'],r['start']))
    report=dict(status='PASS_READ_ONLY_DISCOVERY',binary=str(Path(binary).resolve()),sha256=sha,engine_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        graphs=statistics,candidates=result,priority_counts=dict(collections.Counter(r['priority'] for r in result)),
        existing_binary_changed=False,certified_free_bytes=0,reused_bytes=0,imported_offsets=False,imported_costs=False,integration_approvals=0)
    output=Path(output);output.parent.mkdir(parents=True,exist_ok=True);output.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('PERMUTATION AUDIT',len(result),'windows;',report['priority_counts'],';0 certified/reused bytes',flush=True);return report
if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('binary');parser.add_argument('--output',required=True);parser.add_argument('--detours');args=parser.parse_args();run(args.binary,args.output,args.detours)
