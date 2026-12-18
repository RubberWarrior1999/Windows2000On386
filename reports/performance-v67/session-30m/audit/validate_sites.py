"""Witnesses for dispatch decisions, exact helper binding, loaded aliases and nonresident sites."""
from audit_ram import *
from audit_cfg import md,family
def local(name):
    b=(HERE/name).read_bytes();H[name]=digest(b);return json.loads(b)
def resolve_map(m):
    names={};head=BASE+0x815c0;entry=m.d(head);prev=head;seen=set()
    while entry!=head:
        assert entry not in seen and m.d(entry+4)==prev and len(seen)<256
        seen.add(entry);name=m.name(entry+0x2c).lower()
        if name in ['ntoskrnl.exe','hal.dll','win32k.sys']:names[name]=m.d(entry+0x18)
        prev=entry;entry=m.d(entry)
    assert m.d(head+4)==prev and names['ntoskrnl.exe']==BASE
    return names
def trace(start,stop,buf):
    todo=[start];seen={};ret=[]
    while todo:
        a=todo.pop()
        if a in seen:continue
        assert start<=a<stop
        _,n,mn,op=next(md.disasm_lite(buf[a:stop],a,count=1));seen[a]=mn+' '+op
        assert family(mn) is None and mn not in ['call','lcall','ljmp','int','int3']
        if mn=='ret':ret.append(a);continue
        if mn.startswith('j'):todo.append(int(op,16))
        if mn!='jmp':todo.append(a+n)
    assert ret
    return dict(range=[start,stop],hash=digest(buf[start:stop]),nodes=len(seen),instructions={hex(a):seen[a] for a in sorted(seen)},return_sites=sorted(ret))
def main():
    assert __debug__
    data=local('ram.json');mods=local('cfg.json')['modules'];mf=load('installer-v41/ntoskrnl.exe.manifest.json')
    start=mf['shim_rva'];stats=mf['stats_rva'];flag=mf['direct_privileged_backend']['flags_rva']
    installed=disk();pes={name:pe(raw) for name,raw in installed.items()}
    fix=pes['V66KRNL.EXE'].get_data(start,stats-start)
    assert fix[flag-start:flag-start+497]==bytes(497)
    expected=fix[:flag-start]+bytes([1])*497+fix[flag-start+497:]
    assert digest(expected)==next(iter(data['samples'].values()))['fix_SHA256']
    gates=[(0x64170,0x64188,0x641dc,0x641ed),(0x64194,0x641aa,0x641f0,0x641ff),(0x641b8,0x641d0,0x64200,0x64217),(0x6425c,0x6426e,0x64278,0x642aa),(0x642e8,0x64300,0x642b4,0x642e5)]
    kernel=pefile.PE(data=installed['V66KRNL.EXE']);exports={s.address:s.name.decode() for s in kernel.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
    buf=kernel.get_memory_mapped_image(ImageBase=BASE)
    gate_rows=[]
    for a,site,to,stop in gates:
        assert any(r['family']=='cmpxchg8b' and r['rva']==site and r['class']=='direct_CFG' for r in mods['ntoskrnl.exe']['sites'])
        row=dict(entry=a,site=site,export=exports.get(a),disk=buf[a:a+5].hex(),jump=(b'\xe9'+struct.pack('<i',to-a-5)).hex(),alternate=trace(to,stop,buf))
        gate_rows.append(row)
    profs=[prof(1),prof(2)]
    module_map={};snapshots={}
    for key,s in data['samples'].items():
        run,n=map(int,key[1:].split('c'));m,c=getmem(run,n)
        assert s['raw_SHA256']==c['raw_SHA256'] and s['hook_matches'] and s['balance']==0
        assert m.read(BASE+start,len(expected))==expected
        for r in gate_rows:
            assert m.read(BASE+r['entry'],5).hex()==r['jump']
            assert m.read(BASE+r['site'],4)==bytes.fromhex('0fc74d00')
            a,b=r['alternate']['range'];assert m.read(BASE+a,b-a)==buf[a:b]
        loaded=resolve_map(m);snapshots[key]=dict(gates_checked=len(gates),fix_full_equal_after_markers=True,modules={})
        for name in ('ntoskrnl.exe','hal.dll','win32k.sys','kernel32.dll','ntdll.dll'):
            p=pes['V66KRNL.EXE' if name=='ntoskrnl.exe' else name.upper()]
            va=loaded.get(name,p.OPTIONAL_HEADER.ImageBase);nt=p.DOS_HEADER.e_lfanew
            checks=[(0,2),(60,4),(nt,12),(nt+0x50,4),(nt+0x58,4)]
            header=all(optional(m,va+a,k)==p.get_data(a,k) for a,k in checks)
            binding=header or name in loaded
            snapshots[key]['modules'][name]=dict(base=va,header_tuple=header,module_list=name in loaded,checked=binding)
            if not binding:continue
            for q in mods[name]['sites']:
                if name=='ntoskrnl.exe' and q['family'] in ['xadd','cmpxchg','invlpg','bswap']:continue
                if q['class']!='direct_CFG' and not (name=='ntoskrnl.exe' and q['family']=='cmpxchg8b'):continue
                start_ins=q['root']['start'] if 'root' in q else q['rva']
                raw=q['root']['bytes'] if 'root' in q else q['raw']
                enc=p.get_data(start_ins,len(raw)//2);actual=optional(m,va+start_ins,len(enc))
                id_=name+'+'+hex(start_ins)
                row=module_map.setdefault(id_,dict(family=q['family'],disk=enc.hex(),sp4=raw,at_0f=q['rva'],samples={},hist_UD_PC_match_at_0F=[z[1][va+q['rva']] for z in profs],hist_UD_PC_match_at_start=[z[1][va+start_ins] for z in profs],profile_reference_va=va))
                row['samples'][key]=actual.hex() if actual is not None else None
        print(key,'verified',flush=True)
    for name in ('ntoskrnl.exe','hal.dll','win32k.sys','kernel32.dll','ntdll.dll'):
        subset=[x for i,x in module_map.items() if i.startswith(name+'+')]
        print(name,len(subset),collections.Counter('disk' if a==x['disk'] else 'absent' if a is None else 'other' for x in subset for a in x['samples'].values()),flush=True)
    save('validation.json',dict(inputs=H,gates=gate_rows,snapshots=snapshots,module_sites=module_map,flags_RVA=flag,flags_count=497,fix_expected_SHA256=digest(expected),ordered_entries_eligible_for_integration=False))
if __name__=='__main__':main()
