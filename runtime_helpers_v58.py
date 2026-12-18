"""Three-state, per-image/per-profile selector execution certificates.

These are snapshots from execution of final PE selector bytes in Unicorn with
explicit loader/CPU/NtProtect inputs, NOT captures from a booted Windows guest.
No kernel, driver, ISO or reference disk is patched by this program.
"""
import argparse,collections,inspect,json,struct,time,zlib
from pathlib import Path
from active_helpers_v58 import R,O,read,save,sha,dependency
import test_direct_386_backend as kernel
import test_interlocked_v34 as user
PROFILES=[('am386-dx40',3),('intel-dx2-66',4),('intel-dx4-100',4),('amd-am5x86-133',4),('amd-am5x86-160',4)]
def candidates(data):
    current={x['sha256']:x for x in data['images']};found={}
    def visit(value,path):
        if isinstance(value,dict):
            identity=value.get('output_sha256',value.get('sha256'))
            if identity in current:
                if 'direct_privileged_backend' in value:
                    found[identity]=(dict(value['direct_privileged_backend'],module=current[identity]['module']),path,'kernel')
                elif value.get('selected') and any(k in value for k in ['entry_rva','selector_rva']):
                    kind='user' if 'ntprotect_iat' in value or value.get('module')=='ntdll.dll' else 'driver'
                    found[identity]=(dict(value,module=current[identity]['module'],path=current[identity]['path']),path,kind)
            for v in value.values():visit(v,path)
        elif isinstance(value,list):
            for v in value:visit(v,path)
    for path in sorted((R).glob('installer-v*/*.json')):
        try:visit(read(path),path)
        except (OSError,ValueError):continue
    return current,found
def capture(u,before,image,base,raw,row,profile,kind,manifest):
    after=bytes(u.mem_read(base,len(image)));pe=kernel.d.pefile.PE(data=raw,fast_load=True);cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    refs=collections.defaultdict(list);sites=[];identity=sha(raw)
    for x in row['selected']:
        rva=x['rva'];size=x.get('window_size',x.get('size',len(bytes.fromhex(x.get('window_bytes','')))))
        original=pe.get_data(rva,size);loaded=before[rva:rva+size];effective=after[rva:rva+size]
        ins=next(md.disasm(effective,rva,count=1),None);target=ins.operands[0].imm&0xffffffff if ins and ins.mnemonic in ['jmp','call'] and ins.operands and ins.operands[0].type==2 else None
        expected=x.get('thunk_rva',x.get('helper_rva'));active=target is not None and target==expected
        if active:refs[target].append(rva)
        helper_record=next((h for h in row.get('helpers',[]) if h.get('rva')==expected),{})
        helper_bytes=bytes.fromhex(x.get('thunk_bytes',x.get('helper_bytes',helper_record.get('bytes',''))))
        helper_unchanged=bool(expected is not None and helper_bytes and after[expected:expected+len(helper_bytes)]==before[expected:expected+len(helper_bytes)])
        ops={i.get('op') for i in x.get('ir',[])}|{x.get('op'),x.get('operation'),x.get('kind')}
        purpose='atomic_compatibility' if any(op and any(k in op.lower() for k in ['xadd','cmpxchg','interlocked','exchange','atomic']) for op in ops) else 'bswap_compatibility' if any(op and 'bswap' in op for op in ops) else 'other_compatibility'
        sites.append(dict(rva=rva,file_offset=pe.get_offset_from_rva(rva),disk=original.hex(),loaded=loaded.hex(),effective=effective.hex(),
            changed_by_loader=original!=loaded,changed_by_selector=loaded!=effective,transfer_target=target,expected_helper=expected,
            active_helper_transfer=active,helper_unchanged_since_load=helper_unchanged,helper_loaded_sha256=sha(before[expected:expected+len(helper_bytes)]) if helper_unchanged else None,
            operation=x.get('op',x.get('operation',x.get('kind'))),purpose=purpose,source_contract=x.get('calling_convention',x.get('flags_obligation')),identity_check_helper=False))
    contract=dict(project='windows2000',image_sha256=identity,CPU=profile,load_base=base,selector_kind=kind,harness_sha256=sha(Path(__file__).read_bytes()),
        model='Unicorn final-PE selector execution; explicit family/UP/loader inputs',processor_count=1,preconditions='Exact image; expected import identities; successful modeled protection changes; no concurrent loader mutation',
        guarantees='Selected site bytes captured before/after execution; selector endpoint GPR/flags assertions pass; installed sites are observed, not assumed from historical expected patches',
        exclusions='Not a Windows boot, hardware CPU validation, complete concurrency or helper-exception certificate',integration_approved=False)
    cid=sha(json.dumps(contract,sort_keys=True).encode());dest=O/'runtime'/cid;dest.mkdir(parents=True,exist_ok=True)
    for name,blob in [('loaded',before),('effective',after)]:
        (dest/(name+'.zlib')).write_bytes(zlib.compress(blob,6))
    result=dict(certificate_id=cid,contract=contract,module=row['module'],manifest=str(manifest),manifest_sha256=sha(Path(manifest).read_bytes()),
        disk_sha256=identity,loaded_image_sha256=sha(before),effective_image_sha256=sha(after),snapshots=str(dest),sites=sites,
        shared_references=[dict(helper_rva=k,source_rvas=v,reference_count=len(v)) for k,v in refs.items()],
        installed_transfers=sum(s['active_helper_transfer'] for s in sites),changed_sites=sum(s['changed_by_selector'] for s in sites),
        identity_check_detours_are_separate=True,full_OS_memory_capture=False,independent_image_CPU_contract=True)
    (dest/'certificate.json').write_text(json.dumps(result,indent=2));return result
def instrument():
    src=inspect.getsource(kernel.select_test).replace('    u.emu_start(base+start,base+stop,count=2000000)','    before=bytes(u.mem_read(base,len(image)))\n    u.emu_start(base+start,base+stop,count=2000000)').replace('    return len(actual)','    return u,before,image')
    # Historical v27 oracle compares unrelocated bytes and pads the entire
    # window. Later selectors may patch only patch_size and retain the suffix.
    # The inventory observes executed bytes; it does not approve either patch.
    needle='        assert b==expected,(family,processors,k,x,b.hex(),expected.hex())'
    assert src.count(needle)==1;src=src.replace(needle,'        pass # Observational inventory; no historical-patch assumption')
    ns=dict(kernel.__dict__);exec(compile(src,'v58-kernel-selector-capture','exec'),ns)
    src=inspect.getsource(user.selector)+'\n    return u,before,image\n';us=dict(user.__dict__);exec(compile(src,'v58-user-selector-capture','exec'),us)
    return ns['select_test'],us['selector']
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--scope',choices=['kernels','all'],default='all');a=ap.parse_args();data=read(O/'inventory-activation.json');images,work=candidates(data);kt,ut=instrument();results=[];rejected=[]
    ordered=sorted(work.items(),key=lambda kv:(kv[1][2]!='kernel',kv[1][0]['module'] not in ['ntdll.dll','win32k.sys','gdi32.dll'],kv[1][0]['module']))
    for identity,(row,manifest,kind) in ordered:
        if a.scope=='kernels' and kind!='kernel':continue
        raw=Path(images[identity]['path']).read_bytes();assert sha(raw)==identity;pe=kernel.d.pefile.PE(data=raw,fast_load=True);base=0x80400000 if kind=='kernel' else row.get('original_base',pe.OPTIONAL_HEADER.ImageBase)
        for profile,family in PROFILES:
            key=sha(json.dumps([identity,profile,base,sha(Path(__file__).read_bytes())],sort_keys=True).encode());cache=O/'runtime'/('job-'+key+'.json');cache.parent.mkdir(exist_ok=True)
            if cache.exists():results.append(read(cache));continue
            try:
                u,before,image=ut(row,base,family,1) if kind=='user' else kt(raw,row,base,family,1)
                result=capture(u,before,image,base,raw,row,profile,kind,manifest);cache.write_text(json.dumps(result));results.append(result)
                print('THREE STATES',row['module'],profile,result['installed_transfers'],'helper transfers',result['changed_sites'],'changed',flush=True)
            except Exception as e:rejected.append(dict(module=row['module'],image_sha256=identity,CPU=profile,kind=kind,error=type(e).__name__+': '+str(e)));print('UNRESOLVED',row['module'],profile,str(e)[:160],flush=True)
        save('runtime-inventory.json',dict(scope=a.scope,mode='Executed component snapshots, not live Windows',images_with_selector=len(work),results=results,unresolved=rejected,
            identity_check_JMPs=[x for x in data['distinct_sites'] if x['classification']=='ACTIVE_JMP_EXACT_HELPER'],ISO_changes=0,integration_approved=False))
    print('RUNTIME INVENTORY',len(results),'certificates',len(rejected),'unresolved',flush=True)
if __name__=='__main__':main()
