"""Conservative v30 expansion, selected once at kernel initialization."""
import json
import direct_386_backend as d
import rewrite_blocks_386 as b
from pe_append_386 import kernel_initializer

def append_kernel_backend(p,name,rva,code,items,cfg):
    import build_advanced_386_v29 as build
    # Keep already validated helpers and their addresses, replacing only the
    # initializer. Its unused predecessor remains inert resident padding.
    previous,report=d.append_kernel_backend(p,name,rva,code,items,cfg)
    result=bytearray(previous)
    original=[x for x in items if x.get('domain','kernel')=='kernel']
    native,audit,retained=build.plan_native_add(p,original,report['selected'])
    covered={at for x in retained+native for at in x.get('optimized_instruction_rvas',[x['rva']])}
    missing=[x for x in original if x['op'] in ('bswap','xadd','cmpxchg') and x['rva'] not in covered]
    forbidden=[(x['rva'],x['rva']+x.get('patch_size',x['window_size'])) for x in retained+native]
    forbidden += [(cfg['hook'],cfg['hook']+6),(cfg['gate']-4,cfg['gate']+17)]
    new,pending=b.plan_bswaps(p,missing,forbidden)
    plans=retained[:]
    for plan in native+new:
        result+=b'\x90'*((-len(result))%16);at=rva+len(result)
        assert plan['op']!='bswap_mmx_copy','Kernel MMX aliases require separate review'
        binary=b.compile_block(plan,at);result+=binary
        plan.update(thunk_rva=at,thunk_bytes=binary.hex());plans.append(plan)
    result+=b'\x90'*((-len(result))%16)
    flags=rva+len(result);result+=bytes(len(plans));result+=b'\x90'*((-len(result))%16)
    entry=rva+len(result)
    exports={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    init=kernel_initializer(plans,entry,cpu_count_rva=exports['KeNumberProcessors'],flags_rva=flags)
    result+=init[:-1]+d.asm('cmp byte ptr [esi+0x18],3',entry+len(init)-1)
    result+=d.jump(rva+len(result),cfg['gate']+17)
    report.update(selected=plans,excluded=pending,initializer_rva=entry,flags_rva=flags,
                  gate_bytes=d.jump(cfg['gate']-4,entry,6).hex(),native_add_audit=audit,
                  cpu_selection='One family-3 / uniprocessor selection; two-pass exact relocated-byte guards')
    return bytes(result),report
