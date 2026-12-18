"""Conditional guard domains, source-bound obligations and workload matrix."""
from pathlib import Path
from dxt_v64_common import R,OUT,dependency,read,put,sha
from contract_library_v64 import ProofCache,closure,space_ledger
from dxt_shared_v61 import candidate


def main():
    z=dependency('z3');cache=ProofCache(OUT/'domains/SMT-cache',z)
    inv,h,image,iat,identity,original,seed=candidate()
    contextual=read(R/'reports/atomic-contracts-v61/DXTMSFT/context-guard-v62/proofs.json')
    raw128=bytes.fromhex(contextual['candidate_hex']);assert len(original)==151 and len(seed)==142 and len(raw128)==128
    from hashlib import sha256
    assert sha256(raw128).hexdigest()==contextual['candidate_sha256']
    snapshots=[]
    for name,blob in [('original-151',original),('XCHG-142',seed),('contextual-128',raw128)]:
        p=OUT/'domains'/f'{name}.bin';p.parent.mkdir(parents=True,exist_ok=True)
        if p.exists():assert p.read_bytes()==blob
        else:p.write_bytes(blob)
        snapshots.append(dict(name=name,bytes=len(blob),sha256=sha(p),path=str(p)))
    values=[z.BitVec('code_byte_'+str(i),8) for i in range(17)];signature=bytes.fromhex(identity['implementation_bytes'])
    match=lambda i:z.Or(values[i]==0xf0,values[i]==0x90) if i==9 else values[i]==signature[i]
    accepted=z.And(*[match(i) for i in range(17)])
    word=lambda at,n:z.Concat(*reversed(values[at:at+n])) if n>1 else values[at]
    alternate=bytes.fromhex(identity['alternative_bytes'])
    grouped=z.And(word(0,4)==int.from_bytes(signature[:4],'little'),word(4,4)==int.from_bytes(signature[4:8],'little'),
        z.Or(word(8,4)==int.from_bytes(signature[8:12],'little'),word(8,4)==int.from_bytes(alternate[8:12],'little')),
        word(12,4)==int.from_bytes(signature[12:16],'little'),values[16]==signature[16])
    iat_match,stable,mapped=z.Bools('iat_matches_expected stable_provider_snapshot stable_readable_guard_span')
    context=dict(OS='Windows2000',image_sha256=image['image_sha256'],helper_RVA=h['start'],CPU='am386-dx40',contract='Performance-guard-predicate-only',mode=32)
    bypass=cache.equivalence(z.Not(iat_match),z.And(iat_match,accepted)!=z.And(iat_match,grouped),dict(context,domain='IAT_mismatch'),paths=[z.Not(iat_match)])
    resident=cache.equivalence(z.And(iat_match,stable,mapped),accepted!=grouped,dict(context,domain='stable_readable_provider'),paths=[accepted,z.Not(accepted)])
    assert bypass['normal_state_proved'] and resident['normal_state_proved']
    # Source-bound maximum read footprint. Same-page geometry is weaker than
    # lifetime residency and does not imply identical conditional read traces.
    cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    def absolute_guard_reads(blob):
        out=[]
        for ins in md.disasm(blob,h['start']):
            if ins.mnemonic!='cmp':continue
            for operand in ins.operands:
                if operand.type==cs.x86.X86_OP_MEM and not operand.mem.base and not operand.mem.index:
                    out.append(dict(instruction_RVA=ins.address,address=operand.mem.disp&0xffffffff,width=operand.size))
        return out
    old_reads=absolute_guard_reads(seed);new_reads=absolute_guard_reads(raw128)
    old_footprint={a for r in old_reads for a in range(r['address'],r['address']+r['width'])}
    new_footprint={a for r in new_reads for a in range(r['address'],r['address']+r['width'])}
    assert old_footprint==new_footprint and len(old_footprint)==17
    first=min(old_footprint);last=max(old_footprint);assert first>>12==last>>12
    offset=z.BitVec('guard_byte_offset',32);base=z.BitVec('actual_provider_base',32)
    geometry=cache.equivalence(z.And(base==first,z.ULE(offset,16)),z.LShR(base+offset,12)!=z.LShR(base,12),dict(context,domain='source_bound_page_geometry'),paths=[z.BoolVal(True)])
    assert geometry['normal_state_proved']
    put('domains/guard-footprints.json',dict(source_hashes=snapshots,old_reads=old_reads,new_reads=new_reads,maximum_byte_union=sorted(old_footprint),page=hex(first&~4095),first=hex(first),last=hex(last),proof=geometry,
        conditional_trace_equality=False,requires=['Flat DS mapping for these absolute operands','Readable normal RAM, stable mapping and permissions throughout the guard','Stable code bytes and provider lifetime','No relevant access observers of changed read widths/order'],
        conclusion='Both maximum footprints occupy the same 17 bytes in one 4K page. This discharges geometry only; snapshot residency, COW and asynchronous changes remain separate.',certified_bytes=0))
    # A real snapshot of values does not establish stability over an interval.
    a,b=z.BitVecs('early_provider_byte late_provider_byte',8)
    counter=cache.query(z.And(a==0xf0,b!=a),dict(context,obligation='snapshot_does_not_prove_lifetime'))
    assert counter['status']=='sat'
    obligations={
      'normal_relay_endpoints':dict(established=True,requires=[],evidence='v62 complete-fallback-memory-and-state'),
      'stack_observers':dict(established=False,requires=[]),
      'implicit_XCHG_memory':dict(established=False,requires=['stack_observers']),
      'Windows_exception_recovery':dict(established=False,requires=['implicit_XCHG_memory']),
      'code_readers_and_relocations':dict(established=False,requires=[]),
      'all_entries':dict(established=False,requires=[]),
      'concurrency_and_memory_order':dict(established=False,requires=[]),
      '142_applicable':dict(established=True,requires=['normal_relay_endpoints','Windows_exception_recovery','code_readers_and_relocations','all_entries','concurrency_and_memory_order']),
      'guard_predicate_equivalence':dict(established=resident['normal_state_proved'],requires=[]),
      'guard_same_page_geometry':dict(established=geometry['normal_state_proved'],requires=[]),
      'provider_lifetime_stability':dict(established=False,requires=[]),
      'guard_page_fault_observers':dict(established=False,requires=[]),
      '128_recognized_applicable':dict(established=True,requires=['142_applicable','guard_predicate_equivalence','provider_lifetime_stability','guard_page_fault_observers']),
      '128_IAT_bypass_applicable':dict(established=True,requires=['142_applicable','actual_IAT_mismatch']),
      'actual_IAT_mismatch':dict(established=False,requires=[]),
    }
    graph=closure(obligations);assert '142_applicable' not in graph['closed'] and '128_recognized_applicable' not in graph['closed']
    put('domains/contracts.json',dict(snapshots=snapshots,image=image,guard_domains=dict(IAT_bypass=bypass,stable_readable=resident),snapshot_counterexample=counter,
        graph=graph,obligations=obligations,actual_128_domain_closed=False,actual_142_domain_closed=False,
        meaning='IAT mismatch eliminates the extra provider-read premises only on that branch. It does not discharge the shared stack/fault contract.',cache_metrics=cache.metrics))
    measured=read(R/'reports/atomic-contracts-v61/DXTMSFT/windows-frequency/measured-consumers-r3.json')
    validated=read(R/'reports/atomic-contracts-v61/DXTMSFT/windows-frequency/validated-r3.json')
    assert validated['frequency_qualified'] and len(measured['consumers'])==55
    sites={s['rva']:s for s in inv['sites'] if s['helper']==h['id']}
    matrix=[]
    for c in measured['consumers']:
        n=c['observed_calls'];site=sites[c['RVA']]
        for route in ('recognized','fallback'):
            # Counters are marginal, not a measured joint table. Give bounds,
            # keeping the conservation assumption explicit even when singleton.
            total=measured['recognized_calls'] if route=='recognized' else measured['fallback_calls']
            other=measured['fallback_calls'] if route=='recognized' else measured['recognized_calls']
            matrix.append(dict(consumer_RVA=c['RVA'],site=c['site'],route=route,site_calls=n,
                joint_measured_count=None,conditional_joint_bounds=[max(0,n-other),min(n,total)],
                bound_premise='Complete non-wrapping site/path counters describe the same calls and interval',
                sample='v62-r3: 160 COM objects, 224 total helper calls',calls_per_second=None,
                representative_system_frequency=False,observed_site=n>0,
                entry_domain=dict(CPU='am386-dx40',privilege='Ring3',image_sha256=image['image_sha256'],
                    code_stability='UNPROVED',guard_residency='UNPROVED',stack_observers='UNPROVED',
                    native_operation='InterlockedIncrement',source_function=site['source_function']),
                candidate128_applicable=False,candidate142_applicable=False,integration_certificate=None))
    plans=[
      dict(id='class-lifetime',operations=['enumerate installed DXImageTransform COM classes','CreateInstance','QueryInterface','AddRef/Release'],basis='Extend the existing five-class workload; counters must bind each stage and class',expected_route='recognized if provider remains the recognized implementation; verify dynamically',status='Five historical classes measured; broader coverage not yet executed'),
      dict(id='surface-execution',operations=['create input/output surfaces','IDXTransform::Setup','IDXTransform::Execute','repeat updates and release surfaces'],basis='Actual render/setup paths are absent from create/release-only workload',expected_route='measure; no claimed mapping to remaining 48 sites',status='PROPOSED_NOT_EXECUTED',source='https://learn.microsoft.com/en-us/archive/msdn-magazine/2001/march/graphics-manipulate-digital-images-in-internet-explorer-with-the-directx-transform-sdk'),
      dict(id='local-IE-effects',operations=['offline local generated images','apply supported installed image filters','change properties','release document and filters'],basis='Legitimate image-effect workload; keep guest UI on private desktop',expected_route='measure',status='PROPOSED_NOT_EXECUTED'),
      dict(id='fallback-directed',operations=['Use a separately instrumented lab provider with the same Interlocked ABI and a deliberately nonmatching signature'],basis='Directed correctness/coverage test only; not representative system frequency',expected_route='fallback; verify counters and semantics',status='NOT_EXECUTED; no patch to system exports or production image'),
    ]
    put('consumers/matrix.json',dict(rows=matrix,consumers=55,observed_consumers=7,unobserved_consumers=48,
        total_site_calls=224,recognized_marginal=224,fallback_marginal=0,
        source=str(R/'reports/atomic-contracts-v61/DXTMSFT/windows-frequency/measured-consumers-r3.json'),
        source_sha256=sha(R/'reports/atomic-contracts-v61/DXTMSFT/windows-frequency/measured-consumers-r3.json'),
        workloads=plans,unobserved_is_not_dead=True,new_dynamic_calls=0))
    ledger=space_ledger([dict(OS='Windows2000',image_sha256=image['image_sha256'],build='DXTMSFT-source-bound',alternative=n,
        interval=[h['start']+size,h['end']],certified=False,assigned=False,reused=False,trampolines_removed=0) for n,size in [('142',142),('128',128)]])
    assert ledger[0]['potential']['bytes']==23
    put('domains/space-ledger.json',ledger)
    methods=[R.parent/'486-optimization-lab'/n for n in ['normal_irql_r11_v5.py','normal_trace_r11_v6.py']]+[R.parent/'nt4-386-audit'/'analyze_timing_v48.py']
    put('shared-methodology.json',dict(sources=[dict(path=str(p),sha256=sha(p)) for p in methods],
        adapted=['Separate guard feasibility from normal-state theorem','Track memory footprints, alias premises and partial registers','No implication from local normal trace to exceptional/concurrent closure','Same address and balanced A/A timing controls'],
        foreign_certificates_imported=False,foreign_offsets_imported=False,foreign_measurements_imported=False))
    print('DXT domains: 151/142/128 retained; 110 matrix rows; potential union 23, certified 0',flush=True)


if __name__=='__main__':main()
