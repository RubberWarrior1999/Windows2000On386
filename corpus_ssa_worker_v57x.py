"""Strengthen one content-bound scan with all-known-entry affine SSA."""
import hashlib,json,sys,time
from pathlib import Path
from portable_division_audit_v57 import graphs
from ssa_division_v57x import certify,discover
R=Path(__file__).resolve().parent;O=R/'reports/performance-v57/extension'
def run(source,project,prior=None):
    source=Path(source);sha=hashlib.sha256(source.read_bytes()).hexdigest();identity=hashlib.sha256((R/'ssa_division_v57x.py').read_bytes()+(R/'portable_division_audit_v57.py').read_bytes()+(R/'arithmetic_knownbits_v56.py').read_bytes()+Path(__file__).read_bytes()).hexdigest()
    folder=O/'SSA-corpus';folder.mkdir(exist_ok=True);target=folder/(sha+'-'+identity[:12]+'.json')
    if target.exists():
        saved=json.loads(target.read_text());assert saved['sha256']==sha and saved['model_sha256']==identity;print('SSA CACHE',target,flush=True);return target
    began=time.monotonic();gs,_=graphs(source);candidates=json.loads(Path(prior).read_text())['candidates'] if prior else [];reviewed=[];found=[];metadata=[]
    for graph in gs:
        reviewed+=certify(graph,[r for r in candidates if r['segment']==graph['segment']])
        for width in sorted({i.operands[0].size*8 for i in graph['ins'].values() if i.mnemonic in ['div','idiv'] and i.operands[0].size in [2,4]}):
            meta,rows=discover(graph,width);metadata.append(meta);found+=rows
    result=dict(project=project,source=str(source),sha256=sha,model_sha256=identity,new_SSA_discoveries=found,reviewed=reviewed,analyses=metadata,
        status='KNOWN_CFG_REVIEWED_INDIRECT_ENTRY_CLOSURE_PENDING',seconds=time.monotonic()-began,full_entry_certificates=0,integration_approvals=0)
    target.write_text(json.dumps(result,indent=2));print('SSA SOURCE',project,len(found),target,flush=True);return target
if __name__=='__main__':run(sys.argv[1],sys.argv[2],sys.argv[3] if len(sys.argv)>3 else None)
