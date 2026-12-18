"""Actual complete thunk bytes at original RVAs, private identity-mapped RAM."""
import inspect,json,shutil,struct,sys
from perf_storage_v59 import R,sha
from recover_windows_v57x import NT4
sys.path.insert(0,str(NT4))
import boolean_bench_v24 as b
OUT=R/'reports/performance-v64/full-helper-PIT-r2'
OLD=bytes.fromhex('81e1d50800008165202af7ffff094d20')
NEW=bytes.fromhex('338c252000000081e1d5080000314d20')
ITERATIONS=1000
OPERAND_VA=0x87000
RUN_PREFIX='r2b'

def forms():
    m=json.loads((R/'installer-v41/ntoskrnl.exe.manifest.json').read_text());rows=[]
    for site in [0x53dcd,0xaf3e2,0xc05fc,0xaab4b,0xab750,0xa7e6b]:
        p=next(x for x in m['direct_privileged_backend']['selected'] if x['rva']==site);old=bytes.fromhex(p['thunk_bytes']);new=old
        if site==0x53dcd:assert old.count(OLD)==1;new=old.replace(OLD,NEW)
        rows.append(dict(site_RVA=site,helper_RVA=p['thunk_rva'],return_RVA=site+p['window_size'],old=old.hex(),new=new.hex(),family='helper-'+hex(site),A_A=old==new,original_guards_retained=True,original_helper_bytes=len(old),alternative_helper_bytes=len(new)))
    rows.append(dict(site_RVA=0x60000,helper_RVA=0x60010,return_RVA=0x60020,old=(b'\xe9'+struct.pack('<i',0x60020-0x60010-5)).hex(),new=(b'\xe9'+struct.pack('<i',0x60020-0x60010-5)).hex(),family='matched-empty-gate',A_A=True,original_helper_bytes=5,alternative_helper_bytes=5))
    return rows

def program(rows):
    code='''mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x90000;cld;cli;
    mov [0x80008],edx;mov dword ptr [0x80000],0x24b00001;mov dword ptr [0x80004],0;
    xor eax,eax;mov edi,0x84000;mov ecx,1024;rep stosd;
    mov dword ptr [0x84000],0x85007;mov dword ptr [0x84800],0x85003;mov dword ptr [0x84c00],0x84003;
    mov edi,0x85000;mov eax,7;mov ecx,1024;ptloop:
    mov edx,eax;cmp eax,0xa0000;jb ptstore;cmp eax,0x100000;jae ptstore;add edx,0xf60000;
    ptstore:mov [edi],edx;add edi,4;add eax,4096;dec ecx;jnz ptloop;
    mov eax,0x84000;mov cr3,eax;mov eax,cr0;or eax,0x80000000;mov cr0,eax;jmp paging;
    paging:mov al,0x34;out 0x43,al;xor al,al;out 0x40,al;out 0x40,al;'''
    records=[]
    for case,row in enumerate(rows):
        for block in range(16):
            variant=(block^(block>>1))&1;blob='blob_'+str(case)+'_'+str(variant);body=row['new'] if variant else row['old'];site=row['site_RVA'];helper=row['helper_RVA'];ret=row['return_RVA'];record=0x80100+16*(case*16+block);endpoint=0x94000+36*(case*16+block)
            code+=f'''mov esi,{blob};mov edi,{helper};mov ecx,{len(bytes.fromhex(body))};rep movsb;
            mov byte ptr [{site}],0xe9;mov dword ptr [{site+1}],{helper-site-5};mov byte ptr [{ret}],0xc3;
            mov dword ptr [0x87000],0;call clock;mov [0x82004],eax;mov ebp,{ITERATIONS};c{case}b{block}loop:
            mov eax,1;mov ecx,0x87000;mov edx,0x55667788;mov ebx,0x12345678;mov esi,0x87654321;mov edi,0x10203040;cmp eax,eax;
            call {site};'''
            for i,reg in enumerate(['eax','ebx','ecx','edx','esi','edi','ebp','esp']):code+=f'mov [{endpoint+4*i}],{reg};'
            code+=f'''pushfd;pop dword ptr [{endpoint+32}];dec ebp;jnz c{case}b{block}loop;
            mov [0x82008],eax;call clock;mov edx,eax;mov eax,[0x82004];sub eax,edx;and eax,65535;
            mov [{record}],eax;mov dword ptr [{record+4}],{variant};mov eax,[0x82008];mov [{record+8}],eax;mov eax,[0x87000];mov [{record+12}],eax;inc dword ptr [0x80004];'''
            records.append(dict(case=case,block=block,variant=variant,physical_address=record,iterations=ITERATIONS,operations=ITERATIONS))
            if row.get('native_B'):
                # Only this unique block is changed; its suffix stays at the original VA.
                start=code.rfind(f'mov esi,{blob};');segment=code[start:]
                tail=f'mov byte ptr [{ret}],0xc3;'
                suffix=bytes.fromhex(row['common_suffix']);assert len(suffix)==2
                replacement=f'mov word ptr [{ret}],{int.from_bytes(suffix,"little")};mov byte ptr [{ret+2}],0xc3;'
                if variant:
                    native=bytes.fromhex(row['native_B']);assert len(native)==5
                    replacement+=f'mov dword ptr [{site}],{int.from_bytes(native[:4],"little")};mov byte ptr [{site+4}],{native[4]};'
                assert segment.count(tail)==1;code=code[:start]+segment.replace(tail,replacement)
    code+='''mov dword ptr [0x80000],0x24b0d00d;stop:hlt;jmp stop;
    clock:xor eax,eax;out 0x43,al;in al,0x40;mov ah,al;in al,0x40;xchg al,ah;movzx eax,ax;ret;'''
    for case,row in enumerate(rows):
        for variant in [0,1]:code+='blob_'+str(case)+'_'+str(variant)+':.byte '+','.join(str(x) for x in bytes.fromhex(row['new'] if variant else row['old']))+';'
    code=code.replace('mov ecx,0x87000;',f'mov ecx,{OPERAND_VA};')
    return code,records

def build():
    assert not OUT.exists();rows=forms();code,records=program(rows);b.BENCH=OUT;b.UNROLL=1
    if len(b.PROFILES)==4:b.PROFILES.append(dict(name='amd-am5x86-160',machine='486sp3g',family='am5x86',speed=160000000,multi=4,fpu='internal'))
    b.CASES=[(x['family'],x['old'],x['new'],ITERATIONS) for x in rows]
    original=inspect.getsource(b.build);start=original.index("    code='''");end=original.index('    payload=bytearray(core.assemble')
    source=original[:start]+"    code,records=PROGRAM()\n"+original[end:]
    scope=dict(b.__dict__,PROGRAM=lambda:(code,records));exec(compile(source,'v64-full-helper-PIT-ROM-builder','exec'),scope);scope['build']()
    for profile in b.PROFILES:
        shutil.copytree(NT4/'superopt-v32/profile-runtime/emulator52/roms/video',OUT/profile['name']/'roms/video')
    (OUT/'forms.json').write_text(json.dumps(dict(forms=rows,whole_helper_bytes_executed=True,original_RVA_alignment=True,recursive_PDE_index=768,ordinary_resident_RAM=True,IF=0,Ring=0,no_Windows_MDL_or_scheduler=True,seed_and_endpoint_and_CALL_RET_are_common_harness_cost=True,cycles_need_matched_control_subtraction=True,production_promoted=False),indent=2));print('FULL_HELPER_PIT_BUILT',len(rows))

def summary(data):
    try:result=b.summarize(data)
    except Exception:
        p=OUT/'failed-summary-RAM.bin'
        if not p.exists():p.write_bytes(data)
        raise
    for row in result.get('microbench',[]):
        at=0x94000+36*(row['case']*16+row['block']);row['full_endpoint']=list(struct.unpack_from('<9I',data,at))
    return result

def run(name):
    import boot_86box_private_v14 as private
    b.BENCH=OUT
    private.ROOT=R;source=inspect.getsource(private.main).replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    assert sha(NT4/'emulator52/86Box.exe')=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
    label='perf-v64-full-helpers-'+RUN_PREFIX+'-'+name;assert not (R/'reports'/label).exists()
    exec(compile(source,'v64-hidden-full-helper-PIT','exec'),private.__dict__);sys.argv=[sys.argv[0],label,'90'];private.main(vm_dir=OUT/name,summary_fn=summary,stop_when=lambda r:r['benchmark_marker']=='0x24b0d00d',cpu_label=name)

if __name__=='__main__':build() if sys.argv[1]=='build' else run(sys.argv[1])
