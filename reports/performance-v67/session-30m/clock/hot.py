"""Use only observed v63/v64 dispatch counts; attribute normal direct export paths conservatively."""
from clock_common import *
from collections import defaultdict,deque,Counter
import re,struct
def main():
    pe=image('ntoskrnl.exe','edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e')
    code=pe.get_memory_mapped_image()
    loaded=bytearray(code)
    fixups={e.rva for d in pe.DIRECTORY_ENTRY_BASERELOC for e in d.entries if e.type==3}
    for at in sorted(fixups):
        value=struct.unpack_from('<I',code,at)[0]
        struct.pack_into('<I',loaded,at,(value+0x80400000-pe.OPTIONAL_HEADER.ImageBase)&0xffffffff)
    cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32)
    labels=['performance-v63/profile-workload','performance-v64/profile-workload','performance-v64/profile-workload-r2']
    entries={};versions=[];other=[]
    for study in labels:
        folder=REPORT/study
        t=load(folder/'targets.json');raw=load(folder/'counters.json')
        # v63 sent decimal strings into a hex label field. Decode that epoch only.
        obs={(int(format(e['id'],'x')) if 'v63' in study else e['id']):e for g in raw['groups'] for e in g['targets']}
        assert len(obs)==len(t)==1496
        assert all(obs[e['id']]['pc']==e['pc'] and obs[e['id']]['bytes']==e['bytes'] for e in t)
        assert all(e['post_nonfault_dispatches']==e['byte_matches']+e['mismatch']+e['unreadable'] for e in obs.values())
        if 'v63' in study:
            src=read(REPORT/'performance-v63/profiler-r2/nt4_profile_v32.h')
            assert b'if(valid) {t->hits++;' in src and b'if(!found)t->overflow++;' in src
        else:assert not any(e['overflow'] for e in obs.values())
        meta=load(folder/('analysis.json' if 'v63' in study else 'analysis-v64.json'))
        assert meta.get('workload_complete',meta.get('functional_workload_PASS'))
        pairs=[]
        for i in range(0,1491,3):
            p,ori,h=t[i:i+3];site=p['RVA'];helper=h['RVA']
            assert [p['kind'],ori['kind'],h['kind']]==['selected_branch','original_disk_encoding','helper_entry']
            assert site==ori['RVA']
            width=len(ori['bytes'])//2
            assert p['base']==0x80400000 and loaded[site:site+width].hex()==ori['bytes']
            assert code[helper:helper+len(h['bytes'])//2].hex()==h['bytes']
            assert bytes.fromhex(p['bytes'])[0]==0xe9 and site+5+struct.unpack_from('<i',bytes.fromhex(p['bytes']),1)[0]==helper
            a,b=obs[i]['byte_matches'],obs[i+2]['byte_matches']
            assert a==b
            row=entries.setdefault(site,dict(rva=hex(site),helper=hex(helper),original=ori['bytes'],first=next(md.disasm(code[site:site+16],site)).mnemonic,counts=[],original_encoding_matches=[],roots=[]))
            row['HIGHLOW_offsets']=[i for i in range(width) if site+i in fixups]
            row['disk_bytes']=code[site:site+width].hex()
            assert row['helper']==hex(helper) and row['original']==ori['bytes']
            row['counts'].append(b);row['original_encoding_matches'].append(obs[i+1]['byte_matches'])
            pairs.append(b)
        versions.append(dict(label=study,helper_entries=sum(pairs),nonzero=sum(v>0 for v in pairs),unreadable=sum(row['unreadable']for row in obs.values()),targets_exhausted_context_slots=sum(bool(row['overflow'])for row in obs.values()),context_not_attributed_helper_hits=sum(obs[i]['overflow']for i in range(2,1491,3))))
        other.append([dict(module=e['module'],rva=hex(e['RVA']),kind=e['kind'],lifetime=e['lifetime'],matches=obs[e['id']]['byte_matches']) for e in t[1491:]])
    assert len(entries)==497
    print(versions,flush=True)
    # Build a bounded union of normal, intra-export paths. Stop at calls' targets,
    # other exports, indirect jumps and exceptions. No jump-table guesses.
    section=lambda pc: next((s for s in pe.sections if s.VirtualAddress<=pc<s.VirtualAddress+s.Misc_VirtualSize and s.Characteristics&0x20000000),None)
    symbols={s.name.decode('ascii'):s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name and not s.forwarder and section(s.address)}
    starts=set(symbols.values())
    def family(name):
        if re.search('Mdl|ProbeAndLockPages|UnlockPages|MapLockedPages|UnmapLockedPages',name,re.I):return 'MDL'
        if name.startswith('Mm'):return 'MM'
        if name.startswith(('Ke','Ki','Ps','Nt','Zw')) and re.search('Thread|Wait|Event|Semaphore|Mutex|Schedul|Apc|Dpc|Timer|Priority|Dispatch|Queue|SpinLock',name):return 'dispatch_sync'
        if 'Interlocked' in name:return 'Interlocked'
        if re.search('Memory|Pool|Lookaside|Copy|Zero',name):return 'memory_pool'
        if name.startswith(('Io','NtRead','NtWrite','NtCreateFile','NtOpenFile')):return 'IO'
        return 'other'
    paths=[];coverage=Counter();nroot=Counter()
    cache={}
    for name,start in sorted(symbols.items()):
        kind=family(name)
        nroot[kind]+=1
        q=deque([start]);prev={start:None};count=0
        while q and count<3000:
            pc=q.popleft()
            if pc!=start and pc in starts:coverage['other_export']+=1;continue
            if pc not in cache:cache[pc]=next(md.disasm_lite(code[pc:pc+15],pc,1),None) if section(pc) else None
            ins=cache[pc]
            if not ins:coverage['not_decoded']+=1;continue
            _,size,op,args=ins;count+=1
            if pc in entries:
                entries[pc]['roots'].append(name)
                path=[];here=pc
                while here is not None:path.append(here);here=prev[here]
                path.reverse()
                jumps=[(hex(a),hex(b))for a,b in zip(path,path[1:]) if a+cache[a][1]!=b]
                paths.append(dict(site=hex(pc),root=name,entry=hex(start),category=kind,ordinary_steps=len(path),taken_edges=jumps))
            if op.startswith(('ret','iret','int','sys','ud','hlt','ljmp')):continue
            edges=[]
            if op.startswith(('j','loop')):
                if args.startswith('0x'):edges.append(int(args,16))
                else:coverage['unresolved_edge']+=1
            if op!='jmp':edges.append(pc+size)
            for succ in edges:
                if succ not in prev:prev[succ]=pc;q.append(succ)
        if q:coverage['truncated_roots']+=1
    categories=defaultdict(list)
    for row in entries.values():
        row['categories']=sorted(set(family(s) for s in row['roots']))
        key='unresolved' if not row['roots'] else row['categories'][0] if len(row['categories'])==1 else 'mixed'
        row['repeat_floor']=min(row['counts'])
        categories[key].append(row)
    rank=lambda row:(-row['repeat_floor'],-row['counts'][-1],row['rva'])
    summary={}
    for key in sorted(set(categories)|set(nroot)):
        rows=categories[key]
        summary[key]=dict(sites=len(rows),sites_all_positive=sum(1 for row in rows if row['repeat_floor']),entries=[sum(r['counts'][i] for r in rows) for i in range(3)],leaders=sorted(rows,key=rank)[:4])
        print(key,summary[key]['entries'],[(r['rva'],r['roots'][:2],r['counts']) for r in summary[key]['leaders'][:2]])
    assert all(sum(v['entries'][i]for v in summary.values())==versions[i]['helper_entries'] for i in range(3))
    print(save('hot.json',dict(sources=SOURCES,capstone_version=cs.__version__,versions=versions,other_targets=other,
        caution='Original-image direct paths, calls assumed to return. Root reachability is not caller identity. Mixed and unresolved never allocated to a specific root. Entry counts are not atomic completions, elapsed time, API calls or representative rates. Group names use name heuristics. Repeat floor is the minimum across three different workloads, not a causal lower bound.',
        roots=nroot,edge_limits=coverage,unique_pcs_decoded=len(cache),summary=summary,sites=sorted(entries.values(),key=rank),paths=paths)))
if __name__=='__main__':main()
