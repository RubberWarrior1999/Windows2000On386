"""Reuse the established full-function PIT and real handler ROMs, new inputs."""
import json,sys
import constant_fold_v56 as f
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import boolean_bench_v24 as b
PROFILE160=dict(name='amd-am5x86-160',machine='486sp3g',family='am5x86',speed=160000000,multi=4,fpu='internal')

def configure(variant,kind):
    assert variant in ['byte-compares','inline-tails'] and kind in ['costs','faults']
    if not any(p['name']==PROFILE160['name'] for p in b.PROFILES):b.PROFILES+= [PROFILE160]
    folder='costs' if kind=='costs' else 'fault-ROM';component='reports/constant-fold-v56/compact/'+variant+'/component.json'
    original='maxperf_costs_v54.py' if kind=='costs' else 'maxperf_fault_rom_v54.py'
    text=(f.R/original).read_text();text=text.replace("reports/maxperf-v54/component.json",component)
    text=text.replace('reports/maxperf-v54/'+('costs' if kind=='costs' else 'fault-ROM'),'reports/constant-fold-v56/compact/'+variant+'/'+folder)
    if kind=='costs':
        text=text.replace('WORDS=[0,0xffff,0x0400,0x1b00]','WORDS=[0,0xffff,0x0400,0x0800,0x0c00,0x1b00]')
        text=text.replace("win2000-maxperf-v54-costs-r2-",'win2000-v56-'+variant+'-costs-')
        text=text.replace("r['completed_records']==64","r['completed_records']==16*len(WORDS)")
        text=text.replace("'amd-am5x86-133':0x4e0}","'amd-am5x86-133':0x4e0,'amd-am5x86-160':0x4e0}")
        text=text.replace('Actual compacted v54 helper with both masks fused and all internal relative branches retargeted.',
            'Actual v56 '+variant+' component; original stack ABI and all admitted branches retained or retargeted.')
    else:
        text=text.replace('win2000-maxperf-v54-fault-','win2000-v56-'+variant+'-fault-')
        row=json.loads((f.R/component).read_text());relative=row['new_ret_rva']-row['function_entry_rva']
        assert text.count('0x91 if variant==0 else 0x8d')==1
        text=text.replace('0x91 if variant==0 else 0x8d','0x91 if variant==0 else '+hex(relative))
        text=text.replace('47 versus49 owned instructions and remapped internal PCs; debugger events remain operational.',
            str(row['new_owned_instructions'])+' versus49 owned instructions and remapped internal PCs; execution-breakpoint observation is explicitly reported per CPU model.')
    text=text[:text.index("if __name__=='__main__':")]
    namespace={'__name__':'v56_'+kind};exec(compile(text,'v56-'+variant+'-'+kind,'exec'),namespace)
    return namespace

def main():
    variant,kind,action=sys.argv[1:4];ns=configure(variant,kind)
    if action=='build':
        ns['configure']().build()
    elif action=='summarize':
        ns['summarize' if kind=='costs' else 'analyze']()
    else:ns['run'](action)

if __name__=='__main__':main()
