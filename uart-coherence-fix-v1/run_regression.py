from pathlib import Path
import subprocess,json,datetime,tempfile,shutil,hashlib
W=Path(__file__).resolve().parent
results={}
for label in ['original','fixed']:
 cmd=['gcc','-std=c11','-O1','-g','-Wall','-Wextra','-fsanitize=address,undefined','-fno-omit-frame-pointer']
 if label=='fixed':cmd+=['-DPATCHED=1']
 cmd += [str(W/f'test-{label}.c'),'-o',str(W/f'test-{label}')]
 build=subprocess.run(cmd,capture_output=True,text=True)
 (W/f'build-{label}.log').write_text(build.stdout+build.stderr)
 assert build.returncode==0,build.stderr
 run=subprocess.run([str(W/f'test-{label}')],capture_output=True,text=True)
 (W/f'run-{label}.log').write_text(run.stdout+run.stderr)
 assert run.returncode==0,run.stdout+run.stderr
 results[label]=json.loads(run.stdout)
results['utc']=datetime.datetime.now(datetime.timezone.utc).isoformat()
results['sanitizers']=['address','undefined']
results['full_emulator_built']=False
results['guest_runtime_tested']=False
with tempfile.TemporaryDirectory(prefix='patch-apply-',dir=W) as td:
 tree=Path(td);(tree/'src/device').mkdir(parents=True);(tree/'src/utils').mkdir()
 shutil.copy2(W/'serial.original.c',tree/'src/device/serial.c');shutil.copy2(W/'fifo.original.c',tree/'src/utils/fifo.c')
 for extra in [['--dry-run'],[]]:
  apply=subprocess.run(['patch','-p1',*extra,'-i',str(W/'86box-v5.2-uart-coherence.patch')],cwd=tree,capture_output=True,text=True);assert apply.returncode==0,apply.stdout+apply.stderr
 assert (tree/'src/device/serial.c').read_bytes()==(W/'serial.fixed.c').read_bytes()
 assert (tree/'src/utils/fifo.c').read_bytes()==(W/'fifo.fixed.c').read_bytes()
results['source_patch_apply_verified']=True
(W/'regression-results.json').write_text(json.dumps(results,indent=2)+'\n')
print(json.dumps(results,indent=2))
