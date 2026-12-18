"""Validate every compiled driver site, actual W2K #UD/IRETD and fault guards.

Pure offline component tests against native execution. No live VM access.
Never treats random opcode-shaped data as executable driver code.
"""
from pathlib import Path
import sys, json, hashlib, datetime, traceback, collections, argparse

R = Path(__file__).resolve().parent
parser = argparse.ArgumentParser()
parser.add_argument('--smoke', action='store_true')
parser.add_argument('--iteration', type=int, default=16)
args = parser.parse_args()
N=args.iteration
assert N>=16
sys.argv = [str(R/'test_kernel_386.py'), f'--iteration={N}']
stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
out = R/'reports'/(f'v{N}-all-driver-tests-'+stamp)
out.mkdir(exist_ok=False)
inventory = {x['sha256']: x for x in json.loads(
    (R/'reports/driver-audit-20261010T0940/inventory.json').read_text())['modules']}

# Load definitions only, not either older script's test loop/output writer.
g = {'__file__': str(R/'test_kernel_386.py')}
exec(compile((R/'test_kernel_386.py').read_text().split('results=[]')[0],
             'shim-component-definitions', 'exec'), g)
h = {'__file__': str(R/'test_indirect_native_trap.py')}
exec(compile((R/'test_indirect_native_trap.py').read_text().split("ram=(R/")[0],
             'real-trap-definitions', 'exec'), h)
exec(compile((R/'driver_trap_case_v16.py').read_text(),
             'shared-real-trap-case', 'exec'), h)
trial, pefile = g['trial'], g['pefile']
results = []
case_log = (out/'cases.jsonl').open('x')
progress = dict(status='RUNNING', utc=stamp, output=str(out), smoke=args.smoke,
                cases_passed=0, kernels=[])

def save_progress():
    case_log.flush()
    (out/'progress.json').write_text(json.dumps(progress, indent=2))

def record(row):
    results.append(row)
    progress['cases_passed'] += 1
    case_log.write(json.dumps(row)+'\n')

save_progress()
try:
    for name in ['ntoskrnl.exe', 'ntkrnlmp.exe']:
        raw = (R/f'installer-v{N}'/name).read_bytes()
        man = json.loads((R/f'installer-v{N}'/(name+'.manifest.json')).read_text())
        assert hashlib.sha256(raw).hexdigest() == man['output_sha256']
        p = pefile.PE(data=raw)
        ex = {e.name.decode(): e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
        # Checked trap entry prefixes and the native no-VM86 prologue branch.
        entry_rva = 0x66480 if name == 'ntoskrnl.exe' else 0x69822
        branch_at = entry_rva if name == 'ntoskrnl.exe' else entry_rva+2
        assert p.get_data(branch_at, 10) == bytes.fromhex('f7442408000002000f84')
        if name == 'ntkrnlmp.exe':
            assert p.get_data(entry_rva, 2) == b'\x8b\xff'
        displacement = int.from_bytes(p.get_data(branch_at+10, 4), 'little', signed=True)
        prologue = branch_at+14+displacement
        assert prologue < man['config']['hook'] < prologue+0x100
        assert p.get_data(man['config']['hook'], 1) == b'\xe9'
        p.relocate_image(g['BASE'])
        payload = p.get_memory_mapped_image()
        sites = [x for x in man['items'] if x.get('domain') == 'driver']
        all_sites = len(sites)
        identities = {(x['module_name'], x['module']['sha256']) for x in sites}
        originals = {}
        for module, sha in identities:
            info = inventory[sha]
            source = Path(info['binary']).read_bytes()
            assert hashlib.sha256(source).hexdigest() == sha
            originals[sha] = pefile.PE(data=source)
        for item in sites:
            assert originals[item['module']['sha256']].get_data(item['rva'], item['size']).hex() == item['bytes']
            assert not item.get('instruction_relocations')
        if args.smoke:
            seen = set()
            sites = [x for x in sites if (x['module_name'], x['module']['sha256'], x['op']) not in seen
                     and not seen.add((x['module_name'], x['module']['sha256'], x['op']))]
        start_count = len(results)
        h.update(m=man, payload=payload, ex=ex, entry=g['BASE']+entry_rva,
                 loader_head_rva=0x815c0 if name == 'ntoskrnl.exe' else 0x85bc0)
        if N>=19:
            # Reproduce v18: the boot list remains nonzero and omits late TCPIP.
            tcpip=next(x for x in man['items'] if x.get('domain')=='driver'
                       and x['module_name'].casefold()=='tcpip.sys' and x['rva']==0x45bad)
            for mode in ['stale_boot','early_boot','partial_runtime']:
                for seed in range(4):
                    h['rows']=[]
                    h['selected_driver_base']=0xfeddf000
                    h['actual_trap_case'](tcpip,seed,mode)
                    assert len(h['rows'])==1 and h['rows'][0]['loader_mode']==mode
                    record(dict(kernel=name,module='tcpip.sys',module_sha256=tcpip['module']['sha256'],rva='0x45bad',
                                test='runtime_vs_boot_module_list',mode=mode,seed=seed,passed=True))
        for index, item in enumerate(sites):
            identity = dict(kernel=name, module=item['module_name'],
                            module_sha256=item['module']['sha256'], rva=hex(item['rva']),
                            op=item['op'])
            for seed in range(4):
                h['rows'] = []
                h['selected_driver_base'] = [0xfec41000, 0xa0000000, 0xf4000000, 0xfe000000][seed]
                h['actual_trap_case'](item, seed)
                assert len(h['rows']) == 1
                record(dict(identity, test='real_UD_entry_IRETD', seed=seed, passed=True))
            for guard in ['cpu', 'smp', 'bytes', 'module_checksum', 'module_name', 'module_size']:
                trial(man, payload, ex, item, 1, guard)
                record(dict(identity, test='identity_or_cpu_guard', guard=guard, seed=1, passed=True))
            if 'memory' in item:
                # Both comparison outcomes must fault before writeback.
                # XADD memory admission is value-independent; its arithmetic
                # edge cases are separately exercised by real trap tests.
                for seed in ([0, 1] if item['op'].startswith('cmpxchg') else [1]):
                    for guard in ['pde_missing', 'pte_missing', 'cow', 'readonly', 'large',
                                  'vga', 'outside_ram', 'cross_page']:
                        trial(man, payload, ex, item, seed, guard)
                        record(dict(identity, test='memory_guard', guard=guard, seed=seed, passed=True))
                    width = 8 if item['op'] == 'cmpxchg8b' else 4
                    for target in [0x81000ffc if width == 4 else 0x81000ff8, 0x81000043]:
                        trial(man, payload, ex, item, seed, target_ea=target)
                        record(dict(identity, test='last_page_operand_or_unaligned', address=hex(target), seed=seed, passed=True))
            if index % 50 == 0 or index == len(sites)-1:
                progress.update(current_kernel=name, current_site=index+1, total_sites=len(sites),
                                module=item['module_name'])
                save_progress()
                print(name, index+1, '/', len(sites), 'sites;', len(results), 'cases PASS', flush=True)
        progress['kernels'].append(dict(kernel=name, kernel_sha256=man['output_sha256'],
            sites_tested=len(sites), all_compiled_driver_sites=all_sites, module_identities=len(identities),
            trap_entry_rva=hex(entry_rva), cases=len(results)-start_count, passed=True))
    progress.update(status='PASS', complete=True, all_sites_tested=not args.smoke,
        limits=['Actual W2K trap entry/IRETD with supplied hardware-shaped frame and modeled PTEs.',
                'Native instruction differential reference; no complete DriverEntry, device I/O or full MM simulation.',
                'Only validated compiled sites; excluded candidates remain separately accounted for.'])
except BaseException as exc:
    progress.update(status='FAIL', complete=False, exception=str(exc), traceback=traceback.format_exc(),
                    failed_case=locals().get('identity'), failed_seed=locals().get('seed'),
                    failed_guard=locals().get('guard'))
    save_progress()
    raise
save_progress()
case_log.close()
(R/'reports'/(f'iteration{N}-all-driver-'+('smoke' if args.smoke else 'tests')+'-latest.json')).write_text(json.dumps(
    dict(report=str(out/'progress.json'), smoke=args.smoke, status=progress['status']), indent=2))
print(json.dumps(progress, indent=2))
