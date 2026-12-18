"""Adapt the OS-neutral NT4 vector-6/dispatch counters; no NT4 kernel offsets."""
import inspect,json,sys,argparse
from perf_storage_v59 import R,sha
from recover_windows_v57x import NT4
sys.path.insert(0,str(NT4))
import build_rva_profiler_v32 as base
from build_profiler_v34 import HEADER
OUT=R/'reports/performance-v63/profiler'

def main():
    global OUT
    p=argparse.ArgumentParser();p.add_argument('--revision',type=int,default=1);a=p.parse_args();assert a.revision in [1,2]
    if a.revision==2:OUT=OUT.with_name('profiler-r2')
    assert not OUT.exists()
    h=(NT4/'ud_profiler_v43.h').read_text()
    h=h.replace('NT4_UD43_PHASE','W2K_UD63_PHASE').replace('NT4_UD43_OUTPUT','W2K_UD63_OUTPUT')
    if a.revision==2:
        h=h.replace('uint64_t start;} p43_row;','uint64_t start,negative_debits;} p43_row;')
        h='#ifdef NT4_43_MAIN\nint w63_internal_vector=-1;\n#else\nextern int w63_internal_vector;\n#endif\n'+h
        h=h.replace('if(!p43_init_done)p43_init();nt4_ud43_fallback=', 'w63_internal_vector=-1;if(!p43_init_done)p43_init();nt4_ud43_fallback=')
        h=h.replace('if(debit>=0)r->dispatch_cycles+=debit;','if(debit>=0)r->dispatch_cycles+=debit;else r->negative_debits++;')
        h+='\n#ifdef NT4_43_MAIN\nvoid w63_exception_signal(int num){w63_internal_vector=num;if(num==6)nt4_ud43_signal();}\n#endif\n'
    combined=HEADER.replace('NT4_PROFILE_V32_CFG','W2K_PROFILE_V63_CFG')
    combined=combined.replace('static void nt4_p32_init(void)',h+'\nstatic void nt4_p32_init(void)',1)
    combined=combined.replace('static void nt4_p32_flush(void) {','static void nt4_p32_flush(void) {\n p43_flush();',1)
    src=inspect.getsource(base.main)
    src=src.replace("('386.c','x86_2386_opcodes','2386'),('386_dynarec.c','x86_opcodes','modern')","('386.c','x86_2386_opcodes','2386'),('386_dynarec.c','x86_opcodes','modern'),('386_common.c','NONE','common')")
    anchor="matches=list(re.finditer(pattern,text));assert len(matches)==(1 if engine=='2386' else 4),(filename,len(matches))"
    replacement="""if engine=='common':
   text=text.replace('x86_int(int num)\\n{','x86_int(int num)\\n{\\n    if(num==6 && !x86_int_external)nt4_ud43_signal();',1)
   text=text.replace('int x86_int_external = 0;','extern void nt4_ud43_signal(void);\\nint x86_int_external = 0;',1)
   private=OUT/filename;private.write_text(text);target='src/cpu/CMakeFiles/cpu.dir/'+filename+'.obj';_,v=block(lines,target);obj=OUT/(filename+'.obj')
   command=[compiler]+args(v['DEFINES'])+args(v['FLAGS'])+args(v['INCLUDES'])+['-I'+str(OUT),'-c',str(private),'-o',str(obj)]
   with (OUT/(filename+'-compile.txt')).open('w') as log:r=subprocess.run(command,cwd=BUILD,stdout=log,stderr=subprocess.STDOUT,env=env)
   assert r.returncode==0,(filename,r.returncode);replacements[target]=obj;inputs.append(dict(source=str(source),sha256=sha(source),private_source_sha256=sha(private),object_sha256=sha(obj)));continue
  matches=list(re.finditer(pattern,text));assert len(matches)==(1 if engine=='2386' else 4),(filename,len(matches))"""
    assert src.count(anchor)==1;src=src.replace(anchor,replacement)
    src=src.replace("f'\\n#define NT4_PROFILE_ENGINE", "f'\\n'+('#define NT4_43_MAIN 1\\n' if engine=='2386' else '')+f'#define NT4_PROFILE_ENGINE")
    src=src.replace("+'uint32_t nt4_p32_cr3 = cr3;\\n'","+'uint32_t nt4_p32_cr3 = cr3; p43_before(nt4_p32_pc,nt4_p32_cr3,opcode); int v43_before_cycles=cycles;\\n'")
    src=src.replace("+'if (!cpu_state.abrt) nt4_p32_retire","+'p43_after(v43_before_cycles-cycles); if (!cpu_state.abrt) nt4_p32_retire")
    if a.revision==2:
        src=src.replace('if(num==6 && !x86_int_external)nt4_ud43_signal();','if(!x86_int_external)w63_exception_signal(num);')
        src=src.replace('extern void nt4_ud43_signal(void);','extern void w63_exception_signal(int);')
        src=src.replace('if (!cpu_state.abrt) nt4_p32_retire','if (!cpu_state.abrt && w63_internal_vector<0) nt4_p32_retire')
    scope=dict(base.__dict__,OUT=OUT,HEADER=combined)
    exec(compile(src,'v63-generic-vector6-observer','exec'),scope);scope['main']()
    contract=dict(exe_SHA256=sha(OUT/'86Box.exe'),source_provenance=[dict(path=str(p),SHA256=sha(p)) for p in [NT4/'build_rva_profiler_v32.py',NT4/'build_profiler_v34.py',NT4/'ud_profiler_v43.h']],
        real_internal_vector6_hook=True,external_interrupt_vector6_excluded=True,
        no_guest_writes_or_pageins=True,NT4_offsets_or_certificates_imported=False,
        qualification='PENDING_CPU_PIT_AND_UD_FIXTURE',schema_versions={'targets':34,'UD':43},row_bytes=120 if a.revision==2 else 112,
        targets_exclude_internal_vector_deliveries=a.revision==2,negative_dispatch_debits_explicit_in_live_rows=a.revision==2,
        counters={'attempts':'opcode dispatches, not deliveries','UD':'actual internal vector6 deliveries','opcode_debit':'exclusive dispatch charge excluding outer-loop/other dispatches','inclusive_return_ticks':'until same CR3/FS CPL3 entry, includes scheduling/faults; never add to exclusive costs'},
        full_helper_exclusive_costs_qualified=False,process_lifetimes_and_module_epochs_qualified=False,
        no_Windows_frequency_certificate_until_live_image_identity_and_overflow_checks=True)
    (OUT/'contract.json').write_text(json.dumps(contract,indent=2));print('BUILT_V63_OBSERVER',contract['exe_SHA256'])

if __name__=='__main__':main()
