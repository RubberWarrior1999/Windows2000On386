"""Persist the final focused checks, including their exact source identities."""
import subprocess,sys
from active_helpers_v58 import R,sha
from contracts_v61 import OUT,put

def main():
    rows=[]
    for name in ['test_dxt_v61.py','test_dxt_v62.py','stack_contracts_v62.py','test_permutation_grammar_v62.py']:
        source=R/name;q=subprocess.run([sys.executable,str(source)],cwd=R,capture_output=True,text=True,creationflags=0x08000000)
        rows.append(dict(script=name,sha256=sha(source.read_bytes()),returncode=q.returncode,stdout=q.stdout,stderr=q.stderr));print(name,q.returncode,flush=True)
    put('DXTMSFT/final-tests-v62.json',dict(rows=rows,passed=all(x['returncode']==0 for x in rows),scope='Focused formal/encoding/source/Windows-evidence checks; not an OS stability certificate'))
    assert all(x['returncode']==0 for x in rows)

if __name__=='__main__':main()
