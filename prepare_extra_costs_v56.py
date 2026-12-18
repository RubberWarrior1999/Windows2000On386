"""Build bounded complete, conditioned laboratory programs for discovered folds."""
import json,time
from pathlib import Path
import constant_fold_v56 as f

def main():
    while not (f.O/'certified-corpus.json').exists():time.sleep(2)
    corpus=json.loads((f.O/'certified-corpus.json').read_text());automatic=json.loads((f.O/'automatic-constant-synthesis.json').read_text())
    rows=[];rejected=[];seen=set()
    for alternative in automatic['result']['alternatives']:
        rows.append(dict(id=len(rows),family='automatic-constant129',old=automatic['original'],new=alternative['new'],proof=alternative['proof'],
            construction=alternative['construction'],original_bytes=len(bytes.fromhex(automatic['original'])),new_bytes=alternative['bytes'],hardware_diagnostic_not_integrable=True))
    for row in corpus['constant_candidates']:
        if row['CPU_probe_pattern_requires_preservation'] or not row.get('proof',{}).get('proved'):continue
        old=bytes.fromhex(row['original_slice']);new=bytes.fromhex(row['folded_slice'])
        a,b=f.s.execute(old),f.s.execute(new);variables=set()
        for kind,keys in [('regs',f.s.R),('flags',f.s.m.FLAGS)]:
            for key in keys:variables.update(f.s.variables(f.z.simplify(a[kind][key]!=b[kind][key])))
        prelude=b'';blocked=False
        for reg in f.s.R:
            if reg not in variables:continue
            fact=row['known_bits_before'][reg];value=int(fact['value'],16);mask=int(fact['mask'],16)
            if not mask:continue
            if reg in ['esp','ebp']:blocked=True;break
            if mask==0xffffffff:prelude+=f.d.asm('mov '+reg+','+str(value),0)
            else:
                prelude+=f.d.asm('and '+reg+','+str((~mask)&0xffffffff),0)
                if value:prelude+=f.d.asm('or '+reg+','+str(value),0)
        instructions=f.s.m.instructions(old)+f.s.m.instructions(new)
        if any(any(i.reg_name(reg) in ['esp','ebp','sp','bp'] for reg in i.regs_access()[1]) for i in instructions):blocked=True
        if blocked:
            rejected.append(dict(module=row['module'],rva=row['rva'],reason='Needs a component harness: loop/stack register dependency'));continue
        original,alternative=prelude+old,prelude+new;key=f.d.sha(original+alternative)
        if key in seen:continue
        seen.add(key)
        proof=f.prove(original,alternative,'extra-program-'+key[:20])
        if not proof.get('proved'):
            rejected.append(dict(module=row['module'],rva=row['rva'],reason='Unconditional complete preset-program proof failed',proof=proof));continue
        if len(rows)>=72:
            rejected.append(dict(module=row['module'],rva=row['rva'],reason='Explicit72-program PIT budget; remain unselected'));continue
        rows.append(dict(id=len(rows),family=row['module']+'!'+hex(row['rva']),old=original.hex(),new=alternative.hex(),proof=proof,
            source_sha256=row['source_sha256'],source_rva=row['rva'],original_bytes=len(original),new_bytes=len(alternative),
            construction='COMPLETE_KNOWN_FACT_PRESET_PLUS_ORIGINAL_OR_FOLDED_REGISTER_SLICE',common_input_preset=prelude.hex(),
            preset_cost_common_but_not_claimed_as_source_code=True,code_saving_at_real_source_not_claimed=True,
            actual_source_old_slice=old.hex(),actual_source_new_slice=new.hex(),production_promoted=False))
    f.s.v.dump(f.O/'extra-benchmark-forms.json',dict(status='PASS_ALL_SELECTED_PROGRAMS_PROVED',forms=rows,not_timed=rejected,
        programs_per_ROM=8,batches=(len(rows)+7)//8,maximum_programs=72,no_per_operation_selectors=True,
        measurements_are_not_Windows_throughput=True,production_promoted=False))
    print('EXTRA PIT FORMS',len(rows),'programs;',((len(rows)+7)//8),'batches;',len(rejected),'blocked or budgeted',flush=True)

if __name__=='__main__':main()
