"""Verify exact historical harness bytes after adding the batch selector."""
from v66_common import *

def main():
    current=(R/'native_runtime_v66.py').read_bytes();old=current.decode()
    old=old.replace("LAST=None;STABLE=0;ACTIVE_LABEL=None;CONTROLLER_PREFIX='DX66'","LAST=None;STABLE=0;ACTIVE_LABEL=None")
    old=old.replace("phasepath='/'+CONTROLLER_PREFIX+'.PHS';logpath='/'+CONTROLLER_PREFIX+'CTL.TXT';phase=fs.content(phasepath) if phasepath in fs.files else b'';log=fs.content(logpath) if logpath in fs.files else b'';events=", "phase=fs.content('/DX66.PHS') if '/DX66.PHS' in fs.files else b'';log=fs.content('/DX66CTL.TXT') if '/DX66CTL.TXT' in fs.files else b'';events=")
    old=old.replace("harness_SHA256=sha(Path(__file__)),controller_prefix=CONTROLLER_PREFIX,HAL_repair=", "harness_SHA256=sha(Path(__file__)),HAL_repair=")
    old=old.replace("p.add_argument('--controller-prefix',choices=['DX66','BX66'],default='DX66');a=p.parse_args();CONTROLLER_PREFIX=a.controller_prefix;run(a.label,a.seconds)","a=p.parse_args();run(a.label,a.seconds)")
    old=old.encode();expected=read(O/'Windows/native-COM/v66-XTIDE-BPB-native-input.json')['harness_SHA256'];assert hashlib.sha256(old).hexdigest()==expected
    folder=O/'source-objects';folder.mkdir(exist_ok=True)
    for raw in (old,current):
        path=folder/(hashlib.sha256(raw).hexdigest()+'.py')
        if path.exists():assert path.read_bytes()==raw
        else:path.write_bytes(raw)
    (O/'Windows/native-COM/harness-pre-batch.py').write_bytes(old)
    save('Windows/native-COM/harness-source-history.json',dict(earlier_SHA256=expected,earlier_source_verified_against_original_run_input=True,batch_SHA256=hashlib.sha256(current).hexdigest(),source_objects=str(folder)))
    print('Earlier and batch harness source objects retained with exact input hashes',flush=True)

if __name__=='__main__':main()
