"""Exact-source discovery of single-bit CAS transforms, including imported CAS.

An algebraic candidate is not a patch. Predicates, full old-word results,
caller-visible registers/flags and access faults still require separate proof.
No ISO, installed binary, disk or VM is modified.
"""
import collections,csv,json
from pathlib import Path
import direct_386_backend as d
import rewrite_blocks_386 as b
from classify_native_atomic_loops_386 import const,expr
from capstone.x86_const import X86_OP_REG

R=d.R;O=R/'reports/bit-cas-v37';MASK=0xffffffff


def analyze(rows,at,imported=False,user=False):
    regs={r:('reg',r) for r in d.SAVED};memory={};stack=[];conditions=[];barriers=[];xors=[]
    def address(o):
        a=const(o['disp'])
        if o['base']:a=expr('add',a,regs[o['base']])
        if o['index']:a=expr('add',a,expr('mul',regs[o['index']],const(o['scale'])))
        return a
    def value(o):
        if o['kind']=='imm':return const(o['value'])
        if o['kind']=='reg':
            v=regs[o['family']];return v if o['width']==4 else ('part',v,o['shift'],o['width']*8)
        a=address(o);return memory.get((a,o['width']),('read',a,o['width']))
    def write(o,v):
        if o['kind']=='mem':
            # Width is part of the key: a WORD store never defines a DWORD.
            memory[(address(o),o['width'])]=v
        elif o['width']==4:regs[o['family']]=v
        else:
            old=regs[o['family']];part=('part',old,o['shift'],o['width']*8)
            if v[0] in ('and','or','xor') and v[1]==part and v[2][0]=='const':
                bits=(1<<(8*o['width']))-1;n=v[2][1]&bits
                n=((~(bits<<o['shift']))&MASK)|(n<<o['shift']) if v[0]=='and' else n<<o['shift']
                regs[o['family']]=expr(v[0],old,const(n))
            else:regs[o['family']]=('partial_write',old,v,o['shift'],o['width'])
    for row in rows:
        i=next(d.MD.disasm(bytes.fromhex(row['bytes']),row['rva']),None)
        if i is None or i.bytes.hex()!=row['bytes']:
            return dict(status='unresolved',reason='Incomplete decode')
        op=i.mnemonic.removeprefix('lock ')
        try:args=[b.operand(i,o) for o in i.operands]
        except ValueError as error:
            barriers.append(str(error));continue
        if i.address==at:
            if imported:
                required=3 if user else 1
                if len(stack)<required:return dict(status='unresolved',reason='CAS arguments not recovered',xors=xors)
                expected=stack[-3] if user else stack[-1]
                desired=stack[-2] if user else regs['edx']
                target=stack[-1] if user else regs['ecx']
            else:
                assert op=='cmpxchg'
                expected=regs['eax'];desired=value(args[1]);target=address(args[0])
            break
        if op.startswith('j'):
            conditions.append(row);continue
        if op=='call':
            barriers.append('Call before target CAS');stack=[]
            for reg in ('eax','ecx','edx'):regs[reg]=('call_clobber',reg,i.address)
            continue
        if op in ('cmp','test','nop'):continue
        if op=='push':stack.append(value(args[0]));continue
        if op=='pop':
            write(args[0],stack.pop() if stack else ('unknown_pop',i.address));continue
        if op=='mov':write(args[0],value(args[1]));continue
        if op=='lea':write(args[0],address(args[1]));continue
        if op in ('and','or','xor','add','sub'):
            if op=='xor':xors.append(dict(row,self_zero=len(args)==2 and args[0]==args[1]))
            write(args[0],expr(op,value(args[0]),value(args[1])));continue
        if op in ('inc','dec'):write(args[0],expr('add',value(args[0]),const(1 if op=='inc' else -1)));continue
        if op in ('not','neg'):write(args[0],expr(op,value(args[0])));continue
        if op in ('bts','btr','btc'):
            bit=value(args[1])
            if bit[0]=='const':
                mask=1<<(bit[1]&31);kind={'bts':'or','btr':'and','btc':'xor'}[op]
                write(args[0],expr(kind,value(args[0]),const((~mask)&MASK if op=='btr' else mask)))
            else:write(args[0],('dynamic_bit',op,value(args[0]),bit))
            continue
        barriers.append('Unsupported symbolic operation: '+op)
        for reg in i.regs_access()[1]:
            name=i.reg_name(reg)
            if name in b.FAMILIES:regs[b.FAMILIES[name][0]]=('unknown',name,i.address)
    else:return dict(status='unresolved',reason='Target CAS not reached')
    operation=None;bit=None
    if desired[0] in ('and','or','xor') and desired[1]==expected and desired[2][0]=='const':
        mask=(~desired[2][1])&MASK if desired[0]=='and' else desired[2][1]
        if mask and mask&(mask-1)==0:
            operation={'and':'LOCK BTR','or':'LOCK BTS','xor':'LOCK BTC'}[desired[0]];bit=mask.bit_length()-1
    return dict(status='algebraic_bit_candidate' if operation else 'no_proved_one_bit_relation',
                operation=operation,bit=bit,expected=repr(expected),desired=repr(desired),target=repr(target),
                conditions=conditions,barriers=list(dict.fromkeys(barriers)),xors=xors,
                output_register_expressions={k:repr(v) for k,v in regs.items()},
                warning='Straight-line symbolic discovery only: not all-path liveness, aliasing or whole-function equivalence')


def main():
    O.mkdir(exist_ok=False)
    native=json.loads((R/'reports/native-atomic-opportunities/loop-review.json').read_text())
    imports=json.loads((R/'reports/interlocked-v34/audit.json').read_text());cache={};verified={}
    def pe(source,sha):
        if source not in cache:
            raw=Path(source).read_bytes();assert d.sha(raw)==sha
            cache[source]=d.pefile.PE(data=raw);verified[source]=sha
        return cache[source]
    def check(p,rows):
        for q in rows:assert p.get_data(q['rva'],len(bytes.fromhex(q['bytes']))).hex()==q['bytes']
    reviews=[];xor_windows=[]
    for loop in native['loops']:
        p=pe(loop['source'],loop['sha256']);check(p,loop['instructions'])
        a=analyze(loop['instructions'],loop['cmp_rva'])
        row=dict(module=loop['module'],sha256=loop['sha256'],source=loop['source'],mode=loop['mode'],
                 domain='inline',cas_rva=loop['cmp_rva'],start=loop['start'],end=loop['end'],
                 instructions=loop['instructions'],analysis=a)
        reviews.append(row)
        if a.get('xors'):xor_windows.append(row)
    cas_calls=0;retry_sites=0
    for module in imports['all_import_images']:
        calls=[c for c in module['calls'] if c['name']=='InterlockedCompareExchange']
        if not calls:continue
        p=pe(module['source'],module['sha256'])
        for call in calls:
            cas_calls+=1;assert p.get_data(call['rva'],call['size']).hex()==call['bytes']
            check(p,call['context'])
            if call['retry_windows']:retry_sites+=1
            for loop in call['retry_windows']:
                check(p,loop['instructions']);a=analyze(loop['instructions'],call['rva'],True,call['dll'].lower()=='kernel32.dll')
                row=dict(module=module['module'],sha256=module['sha256'],source=module['source'],
                         mode='user' if call['dll'].lower()=='kernel32.dll' else 'kernel',domain='imported',
                         cas_rva=call['rva'],start=loop['start'],end=loop['end'],instructions=loop['instructions'],analysis=a)
                reviews.append(row)
                if a.get('xors'):xor_windows.append(row)
    candidates=[x for x in reviews if x['analysis'].get('operation')]
    unique={(x['sha256'],x['cas_rva'],x['analysis']['operation'],x['analysis']['bit']) for x in candidates}
    families=collections.Counter(x[2] for x in unique)
    report=dict(status='EXACT_BYTES_REVIEWED_NOT_APPLIED',native_retry_windows=len(native['loops']),imported_cas_calls=cas_calls,
        imported_cas_sites_with_nearby_retry_windows=retry_sites,source_images_verified=len(verified),source_hashes=verified,
        unique_algebraic_bit_sites=len(unique),by_operation=dict(families),candidates=candidates,
        xor_windows_reviewed=xor_windows,all_reviews=reviews,
        manual_function_candidate=dict(module='fltmgr.sys',sha256=None,
            function_rva=0x1953c,cas_rva=0x19551,operation='LOCK BTS',bit=0,
            reason='Only old AL bit 0 selects 0 or STATUS_FLT_DELETING_OBJECT; old full EAX/ESI are discarded before function return',
            unresolved='The incidental volatile EDX full-word result, caller liveness and exact fault/debug context need separate treatment; not approved for release'),
        scope='Reused exact-source catalog windows; no claim of complete CFG recovery or dynamically resolved calls',
        btc_conclusion='No desired = expected XOR a proved one-hot mask candidate in these windows; zeroing XORs and identity comparisons are not toggles',
        vm_modified=False,iso_modified=False,installed_binaries_modified=False,new_sites_applied=0)
    actual=next(x['sha256'] for x in reviews if x['module']=='fltmgr.sys')
    report['manual_function_candidate']['sha256']=actual
    (O/'audit.json').write_text(json.dumps(report,indent=2)+'\n')
    with (O/'candidates.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f);w.writerow(['module','mode','domain','sha256','CAS_RVA','window_start','operation','bit','pre_CAS_conditions','blockers'])
        for x in candidates:w.writerow([x['module'],x['mode'],x['domain'],x['sha256'],hex(x['cas_rva']),hex(x['start']),x['analysis']['operation'],x['analysis']['bit'],len(x['analysis']['conditions']),'; '.join(x['analysis']['barriers'])])
    print(json.dumps({k:report[k] for k in ('native_retry_windows','imported_cas_calls','imported_cas_sites_with_nearby_retry_windows','source_images_verified','unique_algebraic_bit_sites','by_operation')},indent=2),flush=True)


if __name__=='__main__':main()
