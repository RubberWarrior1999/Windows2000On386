"""Source-bound helper inventory and explicit atomicity countermodels."""
import collections,hashlib,json
from pathlib import Path
from investigate_boot_v58 import OUT
from recover_windows_v57x import R,O,FAT16
from portable_arithmetic_proofs_v56 import dependency

def digest(raw):return hashlib.sha256(raw).hexdigest()
def main():
    out=OUT/'atomics';out.mkdir(parents=True,exist_ok=True);pe=dependency('pefile');cs=dependency('capstone');z=dependency('z3')
    raw=(O/'kernel-source.exe').read_bytes();old=(R/'installer-v41/ntoskrnl.exe').read_bytes();m=json.loads((R/'installer-v41/ntoskrnl.exe.manifest.json').read_text())
    assert digest(old)==m['output_sha256'] and raw[0x540:]==old[0x540:]
    assert digest(raw)=='edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e'
    p=pe.PE(data=raw);md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);backend=m['direct_privileged_backend'];rows=[]
    for index,plan in enumerate(backend['selected']):
        at=plan['rva'];size=plan.get('patch_size',plan['window_size']);body=bytes.fromhex(plan['thunk_bytes']);body_at=plan['thunk_rva']
        assert p.get_data(body_at,len(body))==body,(hex(body_at),'helper mismatch')
        on_disk=p.get_data(at,size);native=bytes.fromhex(plan['window_bytes'])[:size]
        import struct
        selected=b'\xe9'+struct.pack('<I',(body_at-at-5)&0xffffffff)+b'\x90'*(size-5)
        ops=list(md.disasm(body,body_at));opname=plan.get('op') or plan.get('ir',[{}])[0].get('op','unknown')
        rows.append(dict(site_RVA=at,operation=opname,window_size=size,original= native.hex(),disk=on_disk.hex(),expected_selected=selected.hex(),
          disk_state='ORIGINAL' if on_disk==native else 'SELECTED' if on_disk==selected else 'OTHER_REQUIRES_ANALYSIS',
          newly_loaded_state='NOT_CAPTURED',effective_state='NOT_CAPTURED',flag_RVA=backend['flags_rva']+index,
          helper_RVA=body_at,helper_bytes=len(body),helper_sha256=digest(body),helper_active=None,
          CLI_RVAs=[i.address for i in ops if i.mnemonic=='cli'],POPFD_RVAs=[i.address for i in ops if i.mnemonic=='popfd'],
          native_locked_operations=[dict(RVA=i.address,assembly=i.mnemonic+' '+i.op_str) for i in ops if i.mnemonic.startswith('lock ') or i.mnemonic=='xchg' and '[' in i.op_str],
          potential_recovery_requires='Specialized profile, all callers/guards/fallbacks/observers and code residency closed',certified_assignable_bytes=0))
    paths=['direct_386_backend.py','build_kernel_exchange_v34.py','build_fltmgr_bts_v38.py','build_cas_syscall_lab_v36.py']
    sources=[dict(path=str(R/name),sha256=digest((R/name).read_bytes())) for name in paths]
    xp=R.parent/'xp486-cpuid/candidate_v3_memory_backend.py';sources.append(dict(path=str(xp),sha256=digest(xp.read_bytes()),foreign_read_only=True))
    regressions=[]
    def check(name,pre,difference,expected,scope):
        solver=z.Solver();solver.set(timeout=3000);solver.add(pre);feasible=str(solver.check());assert feasible=='sat'
        solver.add(difference);result=str(solver.check());assert result==expected,(name,result)
        smt=solver.to_smt2();path=out/(name+'.smt2');path.write_text(smt)
        regressions.append(dict(name=name,result=result,preconditions_feasible=feasible,scope=scope,query=str(path),sha256=digest(smt.encode()),witness={str(v):str(solver.model()[v]) for v in solver.model().decls()} if result=='sat' else None))
    flags,arith=z.BitVecs('entry_EFLAGS arithmetic_flags',32);mask=0x8d5
    merged=(flags&~mask)|(arith&mask)
    check('IF-preserved-in-saved-flags',z.BoolVal(True),(merged&0x200)!=(flags&0x200),'unsat','Normal return only; does not prove exceptional unwinding or stack residency')
    a,delta,other=z.BitVecs('initial_memory delta external_value',32)
    # A hostile writer runs between load and store while IF is zero.
    emulated=a+delta;serial_before=other+delta;serial_after=other
    check('CLI-does-not-exclude-NMI-DMA-writer',z.And(delta!=0,other!=a),z.And(emulated!=serial_before,emulated!=serial_after),'sat','Interleaving model: separate load/add/store is not a locked XADD')
    check('CLI-UP-no-external-writer-XADD',other==a,emulated!=other+delta,'unsat','Only functional final value under explicit exclusion; not an exclusion proof')
    expected,replacement=z.BitVecs('CAS_expected CAS_replacement',32)
    # Failed CMPXCHG performs a write cycle; retry helper must not overwrite a concurrent update with its stale read.
    check('failed-CAS-stale-writeback',z.And(a!=expected,other!=a,other!=expected),a!=other,'sat','External writer between comparison and failure writeback')
    low,high,newlow,newhigh=z.BitVecs('old_low old_high new_low new_high',32)
    observation=z.Concat(high,newlow)
    check('CX8-two-stores-torn-observer',z.And(low!=newlow,high!=newhigh),z.And(observation!=z.Concat(high,low),observation!=z.Concat(newhigh,newlow)),'sat','NMI or DMA observer between two DWORD stores; CLI does not prevent it')
    rw,present,cow,pinned=z.Bools('writable present COW pinned')
    check('pinning-does-not-grant-write-permission',z.And(pinned,present,z.Not(rw),cow),z.Not(rw),'sat','A locked/present page still requires correct access checks and COW resolution')
    pte=z.BitVec('PTE',32)
    check('existing-PTE-mask-rejects-COW-readonly',z.BoolVal(True),z.And((pte&0x61b)==3,z.Or((pte&2)==0,(pte&0x200)!=0)),'unsat','Exact Win2000 helper mask only; not valid for XP PAE or arbitrary versions')
    ir_counts=collections.Counter(i['op'] for p in backend['selected'] for i in p.get('ir',[]))
    report=dict(status='SOURCE_BOUND_INVENTORY_AND_CONDITIONAL_MODELS',source_sha256=digest(raw),header_only_lineage=dict(parent_sha256=digest(old),bytes_from_0x540_identical=True),
      selector_RVA=backend['initializer_rva'],flags_RVA=backend['flags_rva'],site_count=len(rows),operations=dict(collections.Counter(r['operation'] for r in rows)),
      known_helper_body_bytes=sum(r['helper_bytes'] for r in rows),sites=rows,IR_operation_counts=dict(ir_counts),native_unconditional_exchange_loops=sum(bool(p.get('native_unconditional_exchange')) for p in backend['selected']),source_category_warning='Historical bswap_block category may contain XADD/CMPXCHG IR; use IR counts, not the label, to prioritize atomics',sources=sources,regressions=regressions,
      atomicity_certified=False,actual_dynamic_frequency=None,certified_assignable_bytes=0,static_specialization_integrated=False,
      obligations=['Prove target ownership excludes NMI/DMA and noncooperating agents; CLI alone is insufficient',
       'Validate PTE/PDE, COW, access rights, aliases, page boundaries and residency in the exact memory-manager contract',
       'Account for new stack/code accesses and all fault/unwind paths; POPFD proves only reached normal returns',
       'Keep UP gate and CPU-specific paths; SMP is not admitted by a local CLI',
       'Relocating or deleting selector requires all byte-observers, fallback self-restoration and helper consumers closed'],
      XP486_transfer=dict(implementation_transferred=False,certificate_transferred=False,MDL_elimination_approved=False,
       rationale='MDLs provide lifetime/pinning and mapping; they do not replace access/COW checks or exclusion of asynchronous observers. A resident fast path could be investigated only with exact XP page-table/IRQL/trap/SEH contracts and a safe fallback before operand access. Eight-byte atomic visibility remains separate from pinning.'),production_promoted=False)
    (out/'inventory-and-contracts.json').write_text(json.dumps(report,indent=2));print('ATOMIC AUDIT',report['site_count'],report['operations'],'models',len(regressions),'assignable',0)

if __name__=='__main__':main()
