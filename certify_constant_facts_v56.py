"""Recheck discovered constants with loader-relocated definitions unknown.

The first pass is discovery at the frozen image base. This pass prevents a
relocated immediate/LEA from being mistaken for a loader-independent constant.
Only modules with constants need reanalysis: information is only removed.
"""
import collections,json,time
from pathlib import Path
import constant_fold_v56 as f
import arithmetic_knownbits_v56 as k
import scan_constant_multiplications_v56 as scan

def certify(module):
    path=Path(module['source']);raw=path.read_bytes();assert f.d.sha(raw)==module['sha256']
    p=f.d.pefile.PE(data=raw,fast_load=True);p.parse_data_directories(directories=[0,1,5])
    relocated={entry.rva+n for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for entry in block.entries if entry.type for n in range(4)}
    original=k.transfer;invalidated=[]
    def transfer(i,state):
        output=original(i,state)
        if any(byte in relocated for byte in range(i.address,i.address+i.size)):
            writes=i.regs_access()[1];out=list(output)
            for reg in writes:
                alias=k.ALIASES.get(i.reg_name(reg))
                if alias:
                    if out[alias[0]][1]:invalidated.append(dict(rva=i.address,register=k.GPRS[alias[0]],assembly=i.mnemonic+' '+i.op_str))
                    out[alias[0]]=(0,0)
            return tuple(out)
        return output
    k.transfer=transfer
    try:result=scan.analyze(p,dict(module=module['module'],path=module['source'],sha256=module['sha256']))
    finally:k.transfer=original
    result.update(relocated_definition_facts_discarded=list({(r['rva'],r['register']):r for r in invalidated}.values()),
        loader_relocated_immediates_not_assumed_constant=True,initial_preferred_base_candidates=len(module['constant_candidates']))
    for row in result['constant_candidates']:
        operands=row['multiplication'].get('operands',[])
        probe=row['instruction'].startswith('mul ') and row['multiplication'].get('width')==32 and sorted(x for x in operands if x is not None)==[0x81,0x417a000]
        row['CPU_probe_pattern_requires_preservation']=probe
        if probe:row['admission']='REJECT_HARDWARE_DIAGNOSTIC'
        row['loader_independent_known_CFG_facts']=True
        row['all_indirect_entries_closed']=False
    return result

def main():
    dest=f.O/'certified-modules';dest.mkdir(exist_ok=True);done={};seen=set();parents=f.s.v.parent_entries();f.s.v.parent_entries=lambda:parents
    while True:
        corpus_path=f.O/'corpus.json'
        if corpus_path.exists():
            corpus=json.loads(corpus_path.read_text());modules=corpus['modules'];finished=True
        else:
            modules=[];finished=False
            for path in (f.O/'modules').glob('*.json'):
                if path.name in seen:continue
                try:row=json.loads(path.read_text())
                except ValueError:continue
                modules.append(row);seen.add(path.name)
        for module in modules:
            if not module.get('constant_candidates') or module['sha256'] in done:continue
            result=certify(module);done[module['sha256']]=result;f.s.v.dump(dest/(module['sha256']+'.json'),result)
            print('LOADER-SAFE CONST',module['module'],len(module['constant_candidates']),'->',len(result['constant_candidates']),flush=True)
        if finished:break
        time.sleep(2)
    constants=[r for row in done.values() for r in row['constant_candidates']]
    f.s.v.dump(f.O/'certified-corpus.json',dict(status='CONSTANTS_CERTIFIED_FOR_KNOWN_CFG_NOT_INTEGRATION',module_dispositions=corpus['module_count'],
        source_exclusions=corpus['source_exclusions'],modules_with_constants_rechecked=len(done),modules=list(done.values()),constant_candidates=constants,
        preferred_base_discoveries=corpus['known_CFG_constant_multiplications'],loader_independent_known_CFG_constants=len(constants),
        research_SMT_proved=sum(r.get('proof',{}).get('proved',False) for r in constants),
        hardware_diagnostics_preserved=sum(r['CPU_probe_pattern_requires_preservation'] for r in constants),
        removed_relocation_dependent_candidates=corpus['known_CFG_constant_multiplications']-len(constants),
        no_added_constants_can_result_from_discarding_information=True,all_indirect_entries_closed=False,
        production_approved=0,ISO_changes=0))
    print('CERTIFIED CONSTANT CORPUS COMPLETE',len(constants),flush=True)

if __name__=='__main__':main()
