"""Read-only NE copy-window discovery; USE16 costs stay unmeasured."""
import inspect,sys
from pathlib import Path
from active_helpers_v58 import R,O,read,save,sha
import constant_fold_v56 as f
sys.path.insert(0,str(f.s.prior.NT4))
import lea_preconditions_v27 as legacy
def main():
    source=inspect.getsource(legacy.ne_graph).replace("if target:roots[target[0]].add(target[1]);q['internal_target']=target","if target:q['internal_target']=target")
    ns=dict(legacy.__dict__);exec(compile(source,'v58-NE-known-entries','exec'),ns);modules=[];windows=[]
    for row in read(R/'reports/lea-mov-v52/legacy.json')['modules']:
        try:
            path=Path(row['source']);assert path.is_relative_to(R);raw=path.read_bytes();assert sha(raw)==row['sha256'];parsed=ns['ne_graph'](raw)
        except (OSError,AssertionError,ValueError,IndexError,KeyError) as e:modules.append(dict(module=row['resident_module_name'],status='UNRESOLVED_SOURCE_OR_MODEL',reason=str(e)));continue
        count=0
        for seg,graph in parsed['graphs'].items():
            run=[]
            def flush():
                nonlocal count
                if len(run)>=3:
                    count+=1;windows.append(dict(module=row['resident_module_name'],source=row['source'],source_sha256=row['sha256'],segment=seg,offset=run[0].address,
                        file_offset=graph['segment']['file_offset']+run[0].address,mode=graph['segment']['mode'],bytes=''.join(i.bytes.hex() for i in run),
                        instructions=[dict(offset=i.address,assembly=i.mnemonic+' '+i.op_str,operand_bits=8*i.operands[0].size) for i in run],
                        high_GPR_bits_must_be_preserved=True,classification='KNOWN_ENTRY_REGISTER_COPY_WINDOW',timings=None,integration_approved=False))
            for at,i in sorted(graph['instructions'].items()):
                eligible=i.mnemonic=='mov' and len(i.operands)==2 and all(x.type==1 and x.size in [1,2,4] for x in i.operands) and not any(i.reg_name(x.reg) in ['cs','ds','es','ss','fs','gs'] for x in i.operands)
                if run and (run[-1].address+run[-1].size!=at or not eligible):flush();run=[]
                if eligible:run.append(i)
            flush()
        modules.append(dict(module=row['resident_module_name'],sha256=row['sha256'],status='SCANNED',windows=count,segments=len(parsed['graphs'])))
    save('legacy-copy-windows.json',dict(modules=modules,windows=windows,scope='All 62 locally inventoried NE modules, known-entry graph; no relocated data target guessed as code',
        USE32_timings_assigned_to_USE16=False,partial_GPR_synthesis_pending=True,ISO_changes=0))
    print('NE SCAN',len(modules),'modules',len(windows),'copy windows',flush=True)
if __name__=='__main__':main()
