"""Two distinct loader formats in one worker detect graph/ISA state leakage."""
import hashlib,json,subprocess,sys
from pathlib import Path
from test_portable_division_audit_v57 import pe,ne
from corpus_pipeline_v57x import contract,digest,O,R
def main():
    folder=O/'transport-tests';folder.mkdir(exist_ok=True);requests=[]
    fixtures=[('PE',pe(bytes.fromhex('8bc333d2b90a000000f7f18bf06bf60a8bfb2bfe03f2c3'))),('NE',ne(bytes.fromhex('8bc333d2b90a00f7f18bf06bf60a8bfb2bfe03f2c3')))]
    for name,raw in fixtures:
        source=folder/(name+'.bin');source.write_bytes(raw);sha=hashlib.sha256(raw).hexdigest();bound=dict(contract(),projects=['v57x-transport-regression'],source_sha256=sha)
        key=digest(bound);job=dict(path=str(source),sha256=sha,format=name,key=key,contract=bound);path=folder/(name+'-job.json');path.write_text(json.dumps(job));completion=folder/(name+'-completed.json')
        requests.append(dict(job=str(path),nonce=name,completion=str(completion)))
    child=subprocess.Popen([sys.executable,str(R/'corpus_worker_v57x.py'),'--server'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding='utf-8',creationflags=0x08000000)
    stdout,stderr=child.communicate(''.join(json.dumps(r)+'\n' for r in requests),timeout=60);assert child.returncode==0,(stdout,stderr)
    responses=[json.loads(line) for line in stdout.splitlines()];assert len(responses)==2 and all(r['ok'] for r in responses),(responses,stderr)
    results=[json.loads(Path(r['result']).read_text()) for r in responses]
    assert [r['divisions'] for r in results]==[1,1] and [r['division_discoveries'] for r in results]==[3,3]
    details=[json.loads(Path(r['division_report']).read_text()) for r in results];assert details[0]['graphs'][0]['mode']==32 and details[1]['graphs'][0]['mode']==16
    (O/'transport-tests.json').write_text(json.dumps(dict(status='PASS',one_process_two_ISA_contexts=True,graph_state_leakage_rejected=True,
        semantic_core_sha256=hashlib.sha256((R/'corpus_worker_core_v57x.py').read_bytes()).hexdigest(),results=results),indent=2));print('PERSISTENT TRANSPORT PASS: PE32 and NE16 isolated in one process')
if __name__=='__main__':main()
