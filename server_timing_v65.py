"""Source-bound Server2003 windows timed separately from Windows2000."""
import argparse,collections,statistics,hashlib,csv
from dxt_v65 import *
import dxt_timing_v64 as T
from timing_protocol_v64 import balanced_comparison
from diagnostic_costs_v57 import profiles

def select():
    certs=[read(p) for p in (V64/'server2003/certificates').glob('*.json')];groups={}
    for c in sorted(certs,key=lambda c:(c['priority'],c['module'],c['identity']['RVA'])):
        key=c['identity']['old'];groups.setdefault(key,[]).append(c)
    rows=[]
    for old,items in groups.items():
        z=dependency('z3');cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
        regs={i.reg_name(o.reg) for i in md.disasm(bytes.fromhex(old),0) for o in i.operands}
        if 'ebp' in regs:continue # EBP belongs to the loop; no silent substitution.
        c=items[0];new=c['identity']['new'];family='S'+str(len(rows))+'-'+c['module']+'-'+hex(c['identity']['RVA'])
        rows.append(dict(family=family,old=old,new=new,source_sites=[dict(identity=x['identity'],module=x['module'],path=x['path']) for x in items],source_certificate=c))
        if len(rows)==12:break
    save('timing/selection.json',dict(rows=rows,basis='First 12 distinct old byte groups ordered by module-role priority; excludes EBP loop-register conflicts. Not dynamic hotness.',not_certified=True))
    return rows
def configure():
    T.OUT=O;T.BENCH=O/'timing';T.put=save
def build():
    configure();selected=select();cases=[]
    for row in selected:
        for u in (1,2):
            for control in (False,True):cases.append(dict(family=row['family'],old=row['old'],new=row['old'] if control else row['new'],mode=32,unroll=u,alignment=0,reset='all_iteration',tail_fixed=False,capture_iteration=False,control=control,factor='server_source_window',source_image_sha256=row['source_certificate']['identity']['image_sha256'],source_RVA=row['source_certificate']['identity']['RVA']))
    T.cases=lambda kind:cases;T.build('server65')
def analyze():
    rows=[];runs=[]
    for batch in read(O/'timing/server65-batches.json'):
        m=read(O/'timing'/batch/'manifest.json')
        for p in profiles():
            for tag in ('r1','r2'):
                file=R/f'reports/dxt-v64-{batch}-{p["name"]}-{tag}/result.json';d=read(file)
                assert d['completed_records']==len(m['records']) and d['benchmark_marker']=='0x64d00d64' and d['invisible'] and d['private_desktop_never_activated']
                rom=next((O/'timing'/batch/p['name']/'roms/machines').glob('*/*.bin'));raw=rom.read_bytes();assert hashlib.sha256(raw[:65536]).hexdigest()==m['rom_sha256'];assert len(raw)==65536 or raw[:65536]==raw[65536:]
                expected={'am386-dx40':'0x308','intel-dx2-66':'0x433','intel-dx4-100':'0x483','amd-am5x86-133':'0x4e0','amd-am5x86-160':'0x4e0'};assert d['reset_EDX_signature']==expected[p['name']]
                runs.append(dict(path=str(file),sha256=sha(file),records=len(d['records']),ROM_sha256=sha(rom),manifest_sha256=sha(O/'timing'/batch/'manifest.json')))
                for ci,c in enumerate(m['cases']):
                    samples=[s for s in d['records'] if s['case']==ci];assert len(samples)==16
                    assert len({tuple(s['state']) for s in samples})==1
                    assert all(s['observed_CS']==32 and s['state'][7]==0x7f000 and 0<s['ticks']<60000 for s in samples)
                    for s in samples:assert all(s[k]==m['records'][ci*16+s['block']][k] for k in m['records'][ci*16+s['block']])
                    result=balanced_comparison(samples,p['speed'],samples[0]['operations'])
                    rows.append(dict(c,CPU=p['name'],tag=tag,old_bytes=len(c['old'])//2,new_bytes=len(c['new'])//2,ticks=[s['ticks'] for s in samples],**result))
    for row in rows:
        aa=next(c for c in rows if c['control'] and all(c[k]==row[k] for k in ('CPU','tag','family','unroll')))
        limit=max(abs(x) for x in aa['quantization_envelope']);lo,hi=row['quantization_envelope'];row['AA_envelope']=aa['quantization_envelope']
        row['relation']='faster' if lo>limit else 'slower' if hi< -limit else 'inconclusive'
        row['front']=['alternative'] if row['relation']=='faster' and len(row['new'])<=len(row['old']) else ['original','alternative']
        row['original_retained']=True;row['integration_certificate']=None
    save('timing/results.json',dict(rows=rows,runs=runs,records=sum(r['records'] for r in runs),comparisons=len(rows),groups=12,profiles=5,replicates=2,observations='86Box5.2 private ROM, whole reset+loop; no per-iteration memory capture; not Windows or physical hardware',certified_bytes=0))
    fields=['family','source_image_sha256','source_RVA','CPU','unroll','tag','control','old_bytes','new_bytes','mean_cycles_saved','quantization_envelope','AA_envelope','relation','front']
    with (O/'timing/server-comparisons.csv').open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=fields);writer.writeheader();writer.writerows({k:r[k] for k in fields} for r in rows)
    update('server-measurements','done',dict(groups=12,records=sum(r['records'] for r in runs),comparisons=len(rows)))
    print('Validated',len(rows),'comparisons')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['build','run','analyze']);p.add_argument('--batch');p.add_argument('--cpu');p.add_argument('--tag');a=p.parse_args();configure()
    build() if a.action=='build' else analyze() if a.action=='analyze' else T.run(a.batch,a.cpu,a.tag)
