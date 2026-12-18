"""Exact USE32 candidate windows, private ROM/PIT, no disk or ISO attached."""
import argparse
import inspect
import json
from pathlib import Path
import dxt_permutation_costs_v61 as B
from contracts_v61 import OUT,put
from diagnostic_costs_v57 import profiles

FORMS=[('OLE-word-byte-swap','8ae88acc668bc1','86c46689c1'),
       ('CDO-partial-copy','8af18ad0668bc2','88cc6689c2'),
       ('NWSAP-word-byte-copy','668bc88ae98acc','88c588e1'),
       ('WIN32K-overwritten-AL','8ac28afb8bc3','88df89d8'),
       ('DANIM-overwritten-AL','8afb8ac38bc3','88df89d8'),
       ('CLOCK_CONTROL','89d083c00183e80131d031d039f1','89d083c00183e80131d031d039f1')]


def setup(unroll,tag='r2'):
    assert tag.isalnum()
    B.FORMS=FORMS;folder=f'DXTMSFT/lane-research-v63/PIT-u{unroll}'
    B.DIR=OUT/folder
    B.put=lambda name,value:put(name.replace('DXTMSFT/permutation-PIT/',folder+'/'),value)
    for name in ['configure','build','run','analyze']:
        source=inspect.getsource(getattr(B,name))
        source=source.replace('c.UNROLL=2',f'c.UNROLL={unroll}')
        source=source.replace('win2000-v61-permutation-',f'win2000-v63-mixed-u{unroll}-{tag}-')
        source=source.replace('1193182*1000',f'1193182*{500*unroll}')
        source=source.replace('500 iterations x2 unroll',f'500 iterations x{unroll} unroll')
        source=source.replace('EDX is redefined to zero before the endpoint in MOV-temp-redefined; not assumed dead elsewhere','All full registers including partial temporaries retained; no dead-register assumption')
        exec(compile(source,'mixed-lane-v63-'+name,'exec'),B.__dict__)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('action',choices=['build','run','analyze']);ap.add_argument('--unroll',type=int,choices=[1,2],default=2);ap.add_argument('--cpu',choices=[p['name'] for p in profiles()]);ap.add_argument('--tag',default='r2');a=ap.parse_args();setup(a.unroll,a.tag)
    if a.action=='run':
        assert a.cpu
        config=B.DIR/'rom'/a.cpu/'86box.cfg'
        assert config.exists()
        text=config.read_text().lower()
        assert 'hdd_01_fn' not in text and '.iso' not in text,'No disk/ISO may be attached'
        B.run(a.cpu)
    else:getattr(B,a.action)()
