"""Paired 0x67/native encoding costs, including LOCK and register/stack forms."""
import inspect
import json
import statistics
import sys
import validate_boolean_candidates_v45 as v
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import boolean_bench_v24 as b
OUT=v.R/'reports/address-prefix-v49/costs'


def configure():
    b.BENCH=OUT
    body=lambda h:'.byte '+','.join(map(str,bytes.fromhex(h)))+';'
    b.CASES=[('67-BX-SI_to_native-SIB',body('678b00'),body('8b0433'),5000),
             ('67-BX_to_native-disp0',body('678b07'),body('8b4300'),5000),
             ('redundant67-MOVreg_to_LEA',body('678bd3')+'mov eax,edx;',body('8d5300')+'mov eax,edx;',5000),
             ('redundant67-MOVimm_to-C7',body('67b878563412'),body('c7c078563412'),5000),
             ('redundant67-PUSHreg_to-FF',body('67505a'),body('fff05a'),5000),
             ('redundant67-POPreg_to-8F',body('50675a'),body('508fc2'),5000),
             ('LOCK-ADD-67_to_native-SIB',body('f0670100'),body('f0010433'),1000),
             ('native-disp0_vs_no-index-SIB',body('8b4300'),body('8b0423'),5000)]
    source=inspect.getsource(b.build)
    for old,new in [('mov esi,0x82000;','mov esi,0;mov ebx,0x7000;'),
                    ('mov dword ptr [esi],0;','mov dword ptr [0x7000],0x92345678;'),
                    ('mov eax,[esi];mov [{output+12}],eax;','mov eax,[0x7000];mov [{output+12}],eax;')]:
        assert source.count(old)==1;source=source.replace(old,new)
    exec(compile(source,'v49-address-cost-ROM','exec'),b.__dict__)
    return b


def run(name):
    configure()
    import boot_86box_private_v14 as private
    private.ROOT=v.R;source=inspect.getsource(private.main);needle="exe=ROOT/'emulator52/86Box.exe'"
    assert source.count(needle)==1
    source=source.replace(needle,'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    exec(compile(source,'v49-private-cost-launcher','exec'),private.__dict__)
    sys.argv=[sys.argv[0],'win2000-address-v49-costs-'+name,'60']
    private.main(vm_dir=OUT/name,summary_fn=b.summarize,stop_when=lambda r:r['benchmark_marker']=='0x24b0d00d',cpu_label=name)


def summarize():
    configure();manifest=json.loads((OUT/'manifest.json').read_text());rows=[]
    expected={'am386-dx40':0x308,'intel-dx2-66':0x433,'intel-dx4-100':0x483,'amd-am5x86-133':0x4e0}
    for profile in b.PROFILES:
        path=v.R/'reports'/('win2000-address-v49-costs-'+profile['name'])/'result.json';r=json.loads(path.read_text())
        assert r['benchmark_marker']=='0x24b0d00d' and r['completed_records']==128
        assert int(r['reset_EDX_signature'],16)==expected[profile['name']]
        for case,meta in enumerate(manifest['cases']):
            values=[x for x in r['microbench'] if x['case']==case];assert len({(x['result'],x['memory']) for x in values})==1
            old=statistics.median(x['ticks'] for x in values if x['variant']==0);new=statistics.median(x['ticks'] for x in values if x['variant']==1)
            ops=meta['iterations']*16;saved=(old-new)*profile['speed']/(1193182*ops)
            rows.append(dict(cpu=profile['name'],form=meta['name'],old_ticks=old,new_ticks=new,
                             operations_per_sample=ops,samples=16,emulated_cycles_saved=saved,
                             original_profile_should_be_retained_for_cost=saved<0.05,
                             exact_result_and_memory_checksums_equal=True,result_sha256=v.sha_file(path)))
    v.dump(OUT/'results.json',dict(status='PASS',results=rows,ROM_sha256=manifest['rom_sha256'],
           actual_inputs='EBX=7000h, ESI=0: both high halves zero and no 16-bit sum overflow; data at physical 7000h',
           profiles_independent=True,manual_cycles_not_claimed=True,Windows_speedup_not_measured=True,
           scope='86Box 5.2 interpreter, protected flat 32-bit code, paired PIT; inverse 16-bit code costs are not inferred.',
           applied_to_ISO=False))
    print(json.dumps(rows,indent=2))


if __name__=='__main__':
    if len(sys.argv)==1:configure().build()
    elif sys.argv[1]=='summarize':summarize()
    else:run(sys.argv[1])
