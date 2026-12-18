"""Compare every symbolic memory event, including its live architectural state."""
def trace(program,z,width=32,initial=None,memory=None):
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];regs=dict(initial or {r:z.BitVec('initial_'+r,32) for r in names})
    memory=memory if memory is not None else z.Array('initial_memory',z.BitVecSort(32),z.BitVecSort(8));events=[]
    def low(value,bits):return z.Extract(bits-1,0,value) if bits<32 else value
    def write(reg,value,bits):
        value=low(value,bits)
        regs[reg]=z.Concat(z.Extract(31,bits,regs[reg]),value) if bits<32 else value
    for op in program:
        if op['operation']=='mov':write(op['destination'],regs[op['source']],width)
        elif op['operation']=='xchg':
            a,b=op['destination'],op['source'];aa,bb=regs[a],regs[b];write(a,bb,width);write(b,aa,width)
        elif op['operation'] in ['read','write']:
            bits=op['width'];address_bits=op.get('address_bits',32);offset=low(regs[op['base']]+op.get('displacement',0),address_bits)
            offset=z.ZeroExt(32-address_bits,offset) if address_bits<32 else offset
            address=offset+z.BitVec('segment_'+op.get('segment','DS'),32)
            event=dict(operation=op['operation'],address=address,width=bits,segment=op.get('segment','DS'),registers=dict(regs),live_masks=op.get('live_masks',{r:0xffffffff for r in names}))
            if op['operation']=='write':
                value=low(regs[op['source']],bits);event['value']=value
                for n in range(bits//8):memory=z.Store(memory,address+n,z.Extract(8*n+7,8*n,value))
            else:
                values=[z.Select(memory,address+n) for n in range(bits//8)];value=values[-1]
                for b in reversed(values[:-1]):value=z.Concat(value,b)
                event['value']=value;write(op['destination'],value,bits)
            events.append(event)
        else:raise ValueError('No unsupported memory/stack operation may disappear from the trace')
    return dict(registers=regs,memory=memory,events=events)
def differences(a,b,z,final_masks=None):
    if len(a['events'])!=len(b['events']):return z.BoolVal(True)
    diffs=[]
    for old,new in zip(a['events'],b['events']):
        if (old['operation'],old['width'],old['segment'])!=(new['operation'],new['width'],new['segment']):return z.BoolVal(True)
        diffs += [old['address']!=new['address'],old['value']!=new['value']]
        assert old['live_masks']==new['live_masks'],'Observation contracts cannot change while comparing candidates'
        for r,mask in old['live_masks'].items():diffs.append((old['registers'][r]&mask)!=(new['registers'][r]&mask))
    final_masks=final_masks or {r:0xffffffff for r in a['registers']}
    diffs += [(a['registers'][r]&mask)!=(b['registers'][r]&mask) for r,mask in final_masks.items()]
    diffs.append(a['memory']!=b['memory'])
    return z.Or(*diffs)
