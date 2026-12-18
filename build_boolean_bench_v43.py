"""Four independent CPU profiles, hidden synthetic firmware scalar benchmarks."""
import json,sys,shutil,types,re
from pathlib import Path
import direct_386_backend as d
R=d.R;O=R/'reports/boolean-v43/benchmarks'
SEED=0x12345678

def main():
    cases=[('empty','',SEED),
        ('not_pair_old','not eax;not eax',SEED),('not_pair_new','',SEED),
        ('mask_old','and eax,0xffff;and eax,0xff;cmp edx,edx',SEED&255),('mask_new','and eax,0xff;cmp edx,edx',SEED&255),
        ('demorgan_old','not eax;and eax,0xffffff00;not eax;cmp edx,edx',SEED|255),('demorgan_new','or eax,0xff;cmp edx,edx',SEED|255),
        ('xor_cancel_old','xor eax,0x100;xor eax,0x100;cmp edx,edx',SEED),('xor_cancel_new','cmp edx,edx',SEED),
        ('partial_old','and ah,0xf;and ah,3;cmp edx,edx',SEED&0xffff03ff),('partial_new','and ah,3;cmp edx,edx',SEED&0xffff03ff),
        ('bts_old','bts eax,3;bts eax,3;cmp edx,edx',SEED|8),('bts_new','or eax,8;cmp edx,edx',SEED|8),
        ('bswap_mask_old','BSWAP_EAX;and eax,0x00ffffff;BSWAP_EAX;cmp edx,edx',SEED&0xffffff00),('bswap_mask_new','and eax,0xffffff00;cmp edx,edx',SEED&0xffffff00),
        ('bswap_pair_old','BSWAP_EAX;BSWAP_EAX;cmp edx,edx',SEED),('bswap_pair_new','cmp edx,edx',SEED)]
    profiles=[('am386dx40','am386dx',40000000,1,'c747',0x308),('intel486dx2','i486dx2',66666666,2,'c747',0x433),('intel486dx4','idx4',100000000,3,'c747',0x483),('amd5x86','am5x86',133333333,4,'exp4349',0x4e0)]
    original=(R/'build_strength_microbench_v42.py').read_text()
    for name,family,hz,multi,machine,reset in profiles:
        out=O/name;assert not (out/'result.json').exists();out.mkdir(parents=True,exist_ok=True)
        if (out/'plan.json').exists():(out/'plan.json').unlink()
        code=original.replace("    expected={name:","    expected={name:",1)
        start=code.index('    expected={name:');end=code.index("    if '--wide'",start)
        code=code[:start]+"    expected=EXPECTED\n"+code[end:]
        code=code.replace("'mov esp,0x90000','cld'","'mov esp,0x90000','mov [0x6014],edx','cld'")
        code=code.replace('.mkdir(parents=True)','.mkdir(parents=True,exist_ok=True)')
        # The benchmark generator's old expected-result parser is replaced;
        # the firmware and PIT protocol are otherwise the tested v42 harness.
        mod=types.ModuleType('boolean_bench_generated');mod.__file__=str(R/'build_strength_microbench_v42.py')
        argv=sys.argv;sys.argv=['generated','--rom-start']
        try:
            exec(compile(code,mod.__file__,'exec'),mod.__dict__)
            mod.O=out;mod.VM=out/'vm';mod.CASES=[(n,s.replace('BSWAP_EAX','xchg al,ah;rol eax,16;xchg al,ah' if family=='am386dx' else 'bswap eax')) for n,s,v in cases];mod.EXPECTED={n:v for n,s,v in cases}
            mod.main()
        finally:sys.argv=argv
        cfg=(out/'vm/86box.cfg').read_text().replace('cpu_family = am386dx','cpu_family = '+family).replace('cpu_speed = 40000000','cpu_speed = '+str(hz)).replace('cpu_multi = 1','cpu_multi = '+str(multi)).replace('machine = c747','machine = '+machine).replace('fpu_type = 387','fpu_type = 387' if family=='am386dx' else 'fpu_type = internal')
        (out/'vm/86box.cfg').write_text(cfg)
        if machine!='c747':
            target=out/'roms/machines/exp4349/biosdump.bin';target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(out/'roms/machines/c747/486-C747 Tandon.BIN',target)
        plan=json.loads((out/'plan.json').read_text());plan.update(CPU=name,cpu_family=family,MHz=hz/1e6,cpu_hz=hz,machine=machine,expected_reset_edx=reset,
            scope='Bare-metal 86Box interpreter scalar sequences, not Windows workloads or physical-silicon cycle measurements',
            flag_contract='Final CMP kills all arithmetic flags in transformations that change flags; double NOT preserves flags; 386 BSWAP is the native register emulation with flags dead before CMP',
            profile_specific_CPU_selection_not_installed=True)
        (out/'plan.json').write_text(json.dumps(plan,indent=2)+'\n')
    print('Built four independent CPU profiles',flush=True)

if __name__=='__main__':main()
