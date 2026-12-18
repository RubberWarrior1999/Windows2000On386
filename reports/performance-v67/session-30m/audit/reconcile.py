"""Join evidence without adding a helper entry to an overlapping fault path."""
from validate_sites import *
from audit_cfg import detail
import re,csv,io
def main():
    assert __debug__
    ram=local('ram.json');cfg=local('cfg.json');v=local('validation.json');cc=local('crosscheck.json')
    mf=load('installer-v41/ntoskrnl.exe.manifest.json');earlier=load('installer-v19/ntoskrnl.exe.manifest.json')
    raw=disk()['V66KRNL.EXE'];p=pe(raw);start=mf['shim_rva'];stats=mf['stats_rva'];fix=p.get_data(start,stats-start)
    fields=mf['stats_fields'];counts={}
    for i,field in enumerate(fields):
        sig=b'\xff\x83'+struct.pack('<I',stats+4*i)
        offsets=[m.start()+start for m in re.finditer(re.escape(sig),fix)]
        for a in offsets:
            z=next(detail.disasm(p.get_data(a,6),a,count=1))
            assert z.size==6 and z.mnemonic=='inc' and z.operands[0].size==4 and z.operands[0].mem.disp==stats+4*i
        expected=mf['instruction_counts'].get(field,int(field in ('native_fallback','ud_count','native_page_fault')))
        assert len(offsets)==expected
        counts[field]=dict(hits=len(offsets),RVA=stats+4*i,shape=sig.hex(),rva_hash=digest(b''.join(struct.pack('<I',a) for a in offsets)))
    # Negative controls: stale manifest, changed byte in a helper, changed byte in the marker vector.
    oldstats=earlier['stats_rva'];assert oldstats!=stats and start<oldstats<stats
    assert (b'\xff\x83'+struct.pack('<I',oldstats)) not in fix
    m,_=getmem(13,1);oldbytes=m.read(BASE+oldstats,48);assert oldbytes==bytes(48)
    assert m.d(BASE+stats)==ram['samples']['r13c1']['stats']['ud_count']!=0
    mark=v['flags_RVA']-start
    assembled=bytearray(fix);assembled[mark:mark+497]=b'\x01'*497
    assert digest(assembled)==v['fix_expected_SHA256']
    controls={}
    for label,a in [('toggle_marker',mark),('toggle_first_byte_3473E0',0x3473e0-start)]:
        assembled[a]^=1;assert digest(assembled)!=v['fix_expected_SHA256'];assembled[a]^=1;controls[label]='detected_in_local_buffer'
    controls['stale_v19']=dict(stale_RVA=oldstats,correct_RVA=stats,stale_words_zero=12,no_expected_inc=True)
    lexical={r['site']:r['class_linear'] for r in cc['secondary_linear_only']['ntoskrnl.exe']}
    lookup={a:r for r in cfg['modules']['ntoskrnl.exe']['sites'] for a in r['manifest_rvas']}
    blocks=ram['blocks'];assert len(lookup)==542
    rows=[];counts_by_family=collections.defaultdict(collections.Counter);binding=collections.Counter()
    for b in blocks:
        h=b.get('v64_entry_pair',[None,None]);shared=len(b['opcode_rvas'])>1
        for i in b['opcode_rvas']:
            item=lookup[i];a=item['rva'];op=item['family']
            cl=item['class']
            assert cl=='direct_CFG' or lexical[a]=='aligned'
            assert item['raw']==item['installed_at_0F']
            faults=b['v64_UD_per_site'][str(i)]
            route=any(h) or any(faults)
            r=counts_by_family[op];r['total']+=1;r['cfg']+=int(cl=='direct_CFG');r['profile']+=int(route);r['profile_only']+=int(route and cl!='direct_CFG')
            r['no_cfg_no_profile']+=int(not route and cl!='direct_CFG')
            for k in (0,1):
                r['ud'+str(k+1)]+=faults[k]
                if not shared:r['entry'+str(k+1)]+=h[k] or 0
            states=collections.Counter(t['state'] for t in b['states'].values())
            status='profile_both' if any(h) and any(faults) else 'profile_helper' if any(h) else 'profile_UD' if any(faults) else 'no_profile_hit'
            binding[status]+=1
            rows.append(dict(rva=hex(i),op=op,window=hex(b['rva']),shared_window=shared,helper_RVA=hex(b['thunk']) if 'thunk' in b else None,original=item['raw'],static='CFG' if cl=='direct_CFG' else 'linear',profile=status,helper1=h[0],helper2=h[1],UD1=faults[0],UD2=faults[1],resident_branch=states['branch_prefix'],resident_disk=states['disk_relocated'],absent=states['unavailable']))
    assert len({r['rva'] for r in rows})==542
    assert all(not r['helper1'] and not r['helper2'] for r in rows if r['shared_window'])
    assert [sum(r['UD'+str(k)] for r in rows) for k in [1,2]]==ram['profile_kernel_catalog_UD']
    stream=io.StringIO();writer=csv.DictWriter(stream,fieldnames=list(rows[0]),lineterminator='\n');writer.writeheader();writer.writerows(sorted(rows,key=lambda r:int(r['rva'],16)))
    b=stream.getvalue().encode('utf-8');target=HERE/'kernel-sites.csv'
    if target.exists():assert target.read_bytes()==b
    else:target.write_bytes(b)
    print('families',dict(counts_by_family),'binding',binding,flush=True)
    print('historical helper head',sorted([(r['helper1'],r['helper2'],r['rva'],r['window']) for r in rows if r['helper1']],reverse=True)[:8],flush=True)
    save('reconcile.json',dict(inputs=H,fields=counts,control=controls,kernel_profile=binding,by_family=dict(counts_by_family),table_SHA256=digest(b)))
if __name__=='__main__':main()
