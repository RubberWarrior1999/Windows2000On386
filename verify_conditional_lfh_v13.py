"""Verify original registry opt-in, final loaded policy bytes and no-CX8 result."""
from pathlib import Path
import sys,json,hashlib
R=Path(__file__).resolve().parent;label=sys.argv[1]
policy_label=sys.argv[2] if len(sys.argv)>2 else label
sys.path[:0]=[str(R.parent/'nt4-386-audit'),str(R.parent/'xp486-cpuid/tools/python')]
from inspect_installed_boot import FAT16
from inspect_setup_registry import Hive
import pefile
g={'__file__':str(R/'investigate_wait_threads.py')}
exec(compile((R/'investigate_wait_threads.py').read_text().split('ep=uv(')[0],'helper','exec'),g)
hp=json.loads((R/'reports'/label/'lsass-heap.json').read_text())['processes'];assert len(hp)==1;hp=hp[0]
runtime=json.loads((R/'reports'/label/'runtime-v11.json').read_text());events=json.loads((R/'reports'/label/'startup-events.json').read_text())
assert runtime['lsass_alive'] and runtime['v11_resident_shim_verified'] and not any(runtime['bugcheck'])
ep=int(hp['eprocess'],16);base=int(hp['lsasrv_base'],16)
if policy_label!=label:
 current=json.loads((R/'reports'/label/'capture.json').read_text())
 earlier=json.loads((R/'reports'/policy_label/'capture.json').read_text())
 assert current['pid']==earlier['pid'] and current['process']==earlier['process']
 assert earlier['utc']<current['utc'] and current['stable_two_reads']
 old_argv=sys.argv[:];sys.argv[1]=policy_label
 g={'__file__':str(R/'investigate_wait_threads.py')}
 exec(compile((R/'investigate_wait_threads.py').read_text().split('ep=uv(')[0],'helper','exec'),g)
 sys.argv[:]=old_argv
 assert g['read'](ep+0x1fc,16).split(b'\0')[0]==b'lsass.exe' and g['uv'](ep+0x9c)==hp['pid']
pd=g['uv'](ep+0x18);read=lambda a,n:g['read'](a,n,pd)
data=(R/'installer-v13/lsasrv.dll').read_bytes();p=pefile.PE(data=data);p.relocate_image(base);mapped=p.get_memory_mapped_image();patch=json.loads((R/'installer-v13/lfh-policy.json').read_text())
resident=[]
for name,rva,length in [('gate',int(patch['hook_rva'],16),7),('thunk',int(patch['thunk_rva'],16),len(bytes.fromhex(patch['thunk_bytes'])))]:
 actual=read(base+rva,length);assert actual==mapped[rva:rva+length];resident.append({'part':name,'va':hex(base+rva),'bytes':actual.hex(),'matches_final_binary':True})
fs=FAT16(R/'vm/windows2000-386-v13/windows2000-v13-2gb.img');h=Hive(fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM'));value=h.values(h.key('ControlSet001\\Control\\Lsa'))['UseLowFragHeap'];fs.close()
assert value['value']==1 and hp['cx8_feature_advertised']==0 and not hp['lfh_enabled'] and not hp['lsasrv_requests_lfh']
assert hp['frontend_type']==1 and runtime['stats']['cmpxchg8b']==0
assert all(any(e['name']==n and e['signal_state']==1 for e in events) for n in ['SC_AutoStartComplete','LSA_RPC_SERVER_ACTIVE'])
setup=next(p for p in runtime['processes'] if p['name']=='setup.exe')
report={'capture':label,'policy_bytes_capture':policy_label,'registry_opt_in':value['value'],'loaded_policy_sha256':hashlib.sha256(data).hexdigest(),'resident_policy':resident,'heap':hp,'cx8_emulations':runtime['stats']['cmpxchg8b'],'startup_events':events,'kernel_unchanged_verified':True,'bugcheck':runtime['bugcheck'],'setup_thread_states':[t['state'] for t in setup['threads']],'automatic_no_cx8_selection_verified':True,'full_pentium_or_486_boot_tested':False,'installation_complete':False}
(R/'reports'/label/'conditional-lfh-verification.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
