"""SSA regressions: bypass entry, cross-block aliases, sign extension and back edges."""
import json,tempfile,inspect,sys
from pathlib import Path
from test_portable_division_audit_v57 import pe
from portable_division_audit_v57 import graphs
import ssa_division_v57x as s
R=Path(__file__).resolve().parent;O=R/'reports/performance-v57/extension'
def main(output=None):
    rows=[]
    with tempfile.TemporaryDirectory(prefix='ssa-div-v57x-') as folder:
        folder=Path(folder)
        cases=[('normal',bytes.fromhex('8bc333d2b90a000000f7f18bf06bf60a8bfb2bfe03f2c3'),True),
            ('cross-block-alias',bytes.fromhex('8bc3eb0033d2b90a000000f7f18bf06bf60ac3'),True),
            ('bypass-DIV-entry',bytes.fromhex('740d8bc333d2b90a000000f7f18bf06bf60ac3'),False),
            ('signed-CDQ-preserves-EAX',bytes.fromhex('8bc399b9f6fffffff7f98bf06bf6f6f7dec3'),True),
            ('PUSH-POP-constant',bytes.fromhex('8bc333d26a0a59f7f18bf06bf60ac3'),True),
            ('stack-store-invalidates-constant',bytes.fromhex('8bc333d26a0ac704240000000059f7f18bf06bf60ac3'),False),
            ('implicit-STOSD-invalidates-constant',bytes.fromhex('8bc333d26a0aab59f7f18bf06bf60ac3'),False),
            ('late-predecessor-recompute',bytes.fromhex('74048bc3eb048bc3eb0690eb0090eb006a0a8bc333d259f7f183f800740b8bd06bd2f603da4883f808c3'),True)]
        for name,raw,expected in cases:
            path=folder/(name+'.exe');path.write_bytes(pe(raw));gs,_=graphs(path);metadata,found=s.discover(gs[0])
            assert metadata['complete'] and bool(found)==expected,(name,metadata,found)
            rows.append(dict(name=name,status='PASS',discoveries=len(found)))
        # A newly declared interior root has unconstrained input. No earlier
        # successful division may be assumed at that entry.
        gs,_=graphs(folder/'normal.exe');graph=gs[0];graph['roots'].add(0x100d);_,found=s.discover(graph);assert not found
        rows.append(dict(name='interior-root-kills-DIV-precondition',status='PASS'))
        # Demonstrate that this regression actually fails the stale-edge join,
        # rather than merely exercising a branch on both implementations.
        gs,_=graphs(folder/'late-predecessor-recompute.exe');current=s.analyze
        source=inspect.getsource(current);lo=source.index('            # Join CURRENT');hi=source.index('            if incoming.get(destination)',lo)
        source=source[:lo]+"            merged=join(incoming.get(destination),edge)\n"+source[hi:];scope=dict(s.__dict__);exec(compile(source,'stale-edge-regression-only','exec'),scope)
        try:s.analyze=scope['analyze'];_,legacy=s.discover(gs[0])
        finally:s.analyze=current
        _,correct=s.discover(gs[0]);assert correct and not legacy,('Regression must distinguish stale versus current edges',len(legacy),len(correct))
        rows.append(dict(name='legacy-join-reproduces-loss-fixed-join-retains-relation',status='PASS',legacy_discoveries=len(legacy),fixed_discoveries=len(correct)))
    target=Path(output) if output else O/'SSA-regressions.json';target.parent.mkdir(parents=True,exist_ok=True)
    target.write_text(json.dumps(dict(status='PASS',cases=rows,no_indirect_entry_certificate_waived=True),indent=2));print('SSA DIV REGRESSIONS PASS',len(rows))
if __name__=='__main__':main(sys.argv[1] if len(sys.argv)>1 else None)
