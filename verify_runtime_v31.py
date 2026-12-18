"""Run native trap, alias, and image-identity checks without VM access."""
import subprocess,sys,json
from pathlib import Path
R=Path(__file__).resolve().parent;rows=[]
for name in ('test_user_trap_direct.py','test_native_alias_386.py','test_compatible_images_v31.py'):
    print('Starting',name,flush=True)
    log=R/'reports'/('iteration31-'+name+'.log')
    with log.open('wb') as output:
        result=subprocess.run([sys.executable,str(R/name)],cwd=R,stdout=output,stderr=subprocess.STDOUT)
    assert result.returncode==0,(name,str(log))
    rows.append(dict(script=name,log=str(log),passed=True));print(name,'PASS',flush=True)
(R/'reports/iteration31-runtime-components.json').write_text(json.dumps(dict(status='PASS',components=rows),indent=2)+'\n')
