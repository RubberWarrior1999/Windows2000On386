"""Conservative independent lexical sweep plus exact v34 and historical execution cross-checks."""
from validate_sites import *
from audit_cfg import cs,PREFIX,detail
def sweep(name,sites):
    pending={r['rva']:r for r in sites if r['class']=='unresolved'}
    p=pe(load('expanded/'+name));buf=p.get_memory_mapped_image()
    linear=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);linear.skipdata=True;rows=[]
    for sec in p.sections:
        if not sec.Characteristics&0x20000000:continue
        begin=sec.VirtualAddress;end=begin+min(sec.SizeOfRawData,sec.Misc_VirtualSize)
        for a,n,mn,op in linear.disasm_lite(buf[begin:end],begin):
            if b'\x0f' not in buf[a:a+n]:continue
            for t in range(a,a+n):
                if t not in pending:continue
                r=pending.pop(t)
                ix=next(detail.disasm(buf[a:a+n],a),None)
                k=t-a
                if family(mn)==r['family'] and all(x in PREFIX for x in buf[a:t]):label='aligned'
                elif ix is None:label='skip'
                elif ix.imm_offset<=k<ix.imm_offset+ix.imm_size:label='immediate'
                elif ix.disp_offset<=k<ix.disp_offset+ix.disp_size:label='displacement'
                elif k and ix.modrm_offset==k:label='modrm'
                else:label='interior'
                rows.append(dict(site=t,family=r['family'],window_start=a,instruction=mn+' '+op,encoding=buf[a:a+n].hex(),class_linear=label,manifest=bool(r['manifest_rvas'])))
    assert not pending
    return rows
def main():
    assert __debug__
    v=local('validation.json');ram=local('ram.json');cfg=local('cfg.json')['modules']
    hist=load('installer-v34/interlocked.json')['modules'][0];assert hist['module']=='ntdll.dll'
    raw=disk()['NTDLL.DLL'];assert raw==load('installer-v34/user/ntdll.dll') and digest(raw)==hist['sha256']
    img=pe(raw);va=hist['original_base'];assert va==img.OPTIONAL_HEADER.ImageBase
    selected=hist['selected'];patches=[];windows={}
    for q in selected:
        a=q['rva'];size=q['window_size'];before=bytes.fromhex(q['window_bytes']);after=bytes.fromhex(q['replacement_bytes'])
        assert len(before)==len(after)==size and img.get_data(a,size)==before
        assert not q['relocations']
        windows[a]=dict(original=before.hex(),replacement=after.hex(),kind=q['kind'],states={},function=q.get('function_template'))
    active={};changed={}
    for key,s in v['snapshots'].items():
        if not s['modules']['ntdll.dll']['header_tuple']:continue
        run,n=map(int,key[1:].split('c'));mem,_=getmem(run,n)
        def read32(f):
            v=optional(mem,va+hist[f+'_rva'],4);return struct.unpack('<I',v)[0] if v else None
        flags=optional(mem,va+hist['flags_rva'],len(windows));state=read32('state');mode=read32('mode');status=read32('status')
        active[key]=dict(mode=mode,status=status,state=state,flags=flags.hex() if flags else None)
        for a,q in windows.items():
            orig=bytes.fromhex(q['original']);rep=bytes.fromhex(q['replacement'])
            now=optional(mem,va+a,len(rep))
            tag='absent' if now is None else 'selected' if now==rep else 'original' if now==orig else 'different'
            q['states'][key]=tag
        changed[key]=dict(collections.Counter(q['states'][key] for q in windows.values()))
        print(key,changed[key],active[key],flush=True)
    # Verify every changed byte previously found inside a rooted NTDLL instruction against the actual whole-window plan.
    linked={}
    for name,row in v['module_sites'].items():
        if not name.startswith('ntdll.dll+'):continue
        for k,b in row['samples'].items():
            if not b or b==row['disk']:continue
            a=int(name.split('+')[1],16)
            matches=[s for s,w in windows.items() if w['states'][k]=='selected' and s<=a and a+len(b)//2<=s+len(w['replacement'])//2 and w['replacement'][(a-s)*2:(a-s)*2+len(b)]==b]
            assert len(matches)==1
            linked[name+'@'+k]=matches[0]
    historical=[]
    for trial in [1,2]:
        hits,ud,sig=prof(trial);k32=[]
        for n,r in v['module_sites'].items():
            if not n.startswith('kernel32.dll+'):continue
            pc=r['profile_reference_va']+r['at_0f']
            assert r['disk'].startswith('90') and r['sp4'].startswith('f0') and r['disk'][2:]==r['sp4'][2:]
            assert r['samples'] and all(x==r['disk'] for x in r['samples'].values())
            assert sig[pc] and all(r['disk'][2:].startswith(x) or x.startswith(r['disk'][2:]) for x in sig[pc])
            k32.append(dict(RVA=r['at_0f'],deliveries=ud[pc],signatures=sorted(sig[pc]),predecessor_UD=ud[pc-1]))
        historical.append(dict(trial=trial,k32=k32))
    print('linked',len(linked),flush=True)
    linear={};series={}
    for name,mod in sorted(cfg.items()):
        subset=sweep(name,mod['sites']);linear[name]=subset;series[name]=dict(collections.Counter(r['class_linear'] for r in subset));print(name,series[name],flush=True)
    f=[r for subset in linear.values() for r in subset]
    print('linear',collections.Counter((r['class_linear'],r['manifest']) for r in f),flush=True)
    # Strictly distinguish post-boot absence from historical non-visitation.
    invisible=[b for b in ram['blocks'] if all(t['state']=='unavailable' for t in b['states'].values())]
    invisible_visited=[b['rva'] for b in invisible if max(b.get('v64_entry_pair',[0]))>0]
    absent_UD=[(b['rva'],b['v64_UD_per_site']) for b in invisible if any(max(t)>0 for t in b['v64_UD_per_site'].values())]
    save('crosscheck.json',dict(inputs=H,ntdll_windows=windows,ntdll_states=active,ntdll_summary=changed,ntdll_confirmed_changes=linked,kernel32_UD=historical,secondary_linear_only=linear,summary=series,all_snapshots_absent=len(invisible),absent_windows_with_historical_helper=invisible_visited,absent_historical_UD=absent_UD))
if __name__=='__main__':main()
