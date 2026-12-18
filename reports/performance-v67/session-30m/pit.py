"""Private 86Box/PIT lab for NT5. No OS images. Fixed addresses within each case."""
from exchange import *
import inspect,shutil,time,statistics as st,os
import full_helper_pit_perf_v64 as bench
b=bench.b
root=D/'pit';runtime=root/'reports'
cpu={'am386-dx40':(40000000,0x308),'intel-dx2-66':(66666666,0x433)}
exe=bench.NT4/'emulator52/86Box.exe'
assert sha(exe.read_bytes())=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
assert ld(D/'exchange.json')['candidate']==new.hex()
N=600
def cases():
    rows=[]
    for name,a,z,busy in [('A-A',old,old,0),('B-B',new,new,0),('guarded-free',old,new,0),('guarded-busy',old,new,1),('guarded-reverse',new,old,0)]:
        rows.append(dict(family=name,site_RVA=site,helper_RVA=helper,return_RVA=site+5,old=a.hex(),new=z.hex(),busy=busy))
    q='558bec51518d45f850ff7508';mov='558bec51518bc450ff7508';push='558bec515154ff7508'
    for name,a,z in [('Q-AA',q,q),('Q-MOV-BB',mov,mov),('Q-PUSH-BB',push,push),('Q-MOV',q,mov),('Q-PUSH',q,push),('Q-MOV-reverse',mov,q),('Q-PUSH-reverse',push,q)]:
        tail='ff150c200800c9c20400'
        rows.append(dict(family=name,site_RVA=0x68000,helper_RVA=0x69000,return_RVA=0x68005,old=a+tail,new=z+tail,busy=0))
    return rows
def program(rows):
    bench.ITERATIONS=N;bench.OPERAND_VA=0x80087000
    code,records=bench.program(rows)
    # Local NtQueryPerformanceCounter register prefix + RET 8. No INT or HAL.
    stub=bytes.fromhex('b8900000008d542404c20800')
    init='mov dword ptr [0x8200c],0x6a000;'+''.join(f'mov byte ptr [{0x6a000+i}],{c};' for i,c in enumerate(stub))
    code=code.replace('paging:','paging:'+init)
    for index,row in enumerate(rows):
        for blk in range(16):
            tag=f'c{index}b{blk}loop:'
            s=code.index(tag);e=code.index('call ',s);prefix=code[s:e]
            assert prefix.count('mov eax,1;')==1
            seed=f"mov ecx,0x80087000;mov dword ptr [ecx],{row['busy']};mov edx,1;mov ebx,0;mov eax,[ecx];mov esi,0x87654321;mov edi,0x10203040;cmp ebx,ebx;"
            if row['family'].startswith('Q-'):seed+='push ecx;'
            code=code[:s]+tag+seed+code[e:]
    assert code.count(f'mov byte ptr [{site+5}],0xc3;')==80
    code=code.replace(f'mov byte ptr [{site+5}],0xc3;',f'mov word ptr [{site+5}],0xc33b;mov byte ptr [{site+7}],0xc3;')
    return code,records
def build():
    assert not root.exists()
    rows=cases();b.PROFILES=[x for x in b.PROFILES if x['name'] in cpu]
    b.BENCH=root;b.UNROLL=1;b.CASES=[(x['family'],x['old'],x['new'],N) for x in rows]
    orig=inspect.getsource(b.build)
    source=orig[:orig.index("    code='''")]+"    code,records=PROGRAM()\n"+orig[orig.index('    payload=bytearray(core.assemble'):]
    source=source.replace('not NT4 end-to-end throughput','NT5 standalone helper and QPC prefix; not OS throughput')
    scope=dict(b.__dict__,PROGRAM=lambda:program(rows))
    exec(compile(source,'NT5-private-PIT-ROM','exec'),scope);scope['build']()
    runtime.mkdir()
    rom={}
    for name in cpu:
        sub=root/name/'roms/video/vga';sub.mkdir(parents=True)
        vga=exe.parent/'roms/video/vga/ibm_vga.bin';shutil.copyfile(vga,sub/vga.name)
        files=[f for f in (root/name).rglob('*') if f.is_file()]
        rom[name]={str(f.relative_to(root)):sha(f.read_bytes()) for f in files}
    (root/'design.json').write_text(json.dumps(dict(rows=rows,iterations=N,exe=sha(exe.read_bytes()),rom=rom,scope='AAB4B guarded normal path and suffix. QPC stack prefix, simulated indirect stub, no syscall. Same site, helper, stack. 4 ABBA quartets + reversed rows. Primary median of quartet A-B means, reverse signs normalized, noise=max abs quartet of matched identities or two ticks; require both orders beyond noise.',inputs={p.name:sha(p.read_bytes()) for p in (Path(__file__),Path(bench.__file__),Path(b.__file__))}),indent=2))
def run(name):
    assert name in cpu and shutil.disk_usage(root).free>35000000000
    design=ld(root/'design.json')
    assert all(sha((root/p).read_bytes())==h for p,h in design['rom'][name].items())
    assert 'hdc_1 = none' in (root/name/'86box.cfg').read_text()
    import boot_86box_private_v14 as private
    b.BENCH=root;private.ROOT=root
    src=inspect.getsource(private.main)
    src=src.replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(exe))+')')
    # Do not persist the guest RAM buffer. Keep the exact PIT records only.
    needle="(out/'guest-ram.bin').write_bytes(data);"
    assert src.count(needle)==1
    src=src.replace(needle,'').replace('print(json.dumps(result,indent=2),flush=True)',"print(result.get('completed_records'),result.get('benchmark_marker'),flush=True)")
    exec(compile(src,'NT5-private-PIT','exec'),private.__dict__)
    def read(data):
        result=b.summarize(data)
        for row in result.get('microbench',[]):
            at=0x94000+36*(row['case']*16+row['block']);row['full_endpoint']=list(struct.unpack_from('<9I',data,at))
        return result
    sys.argv=[sys.argv[0],name,'90']
    private.main(vm_dir=root/name,summary_fn=read,stop_when=lambda r:r['benchmark_marker']=='0x24b0d00d',cpu_label=name)
    result=ld(runtime/name/'result.json')
    assert result.get('benchmark_marker')=='0x24b0d00d' and result['completed_records']==192

if __name__=='__main__':
    if sys.argv[1]=='build':build()
    else:run(sys.argv[1])
