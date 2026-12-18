"""Read-only structural relay search. No cross-project certificates or costs."""
import collections,subprocess
from pathlib import Path
from contracts_v61 import OUT,put
from active_helpers_v58 import R,read,sha
from dxt_shared_v61 import candidate
import direct_386_backend as d

def main():
    inv,h,im,iat,identity,old,new=candidate();paths={};active={}
    for i in inv['images']:
        if Path(i['path']).is_file():paths[('Windows2000',str(Path(i['path'])))]=i['image_sha256']
    for x in inv['helpers']:active[('Windows2000',x['image_sha256'],x['start'])]=dict(sites=len(x['sites']),kind='source-bound component activation; not live Windows')
    xp=read(R.parent/'xp386-port/atomic-function-v46/local-compaction/all-XP-helpers.json')
    for s in xp['sites']:
        paths['XP386',s['path']]=s['source_sha256']
        if s['status']=='ACTIVE_EXACT_STUB':active['XP386',s['source_sha256'],s['stub_rva']]=dict(kind='historical recorded stub; local bytes rechecked; no new runtime certificate')
    # Current NT4 emitted baseline; Server2003 versions remain separate images.
    roots={'NT4':[R.parent/'nt4-386-audit/maxperf-v30/revision2/profile386/full'],'Server2003':[R.parent/'server2003-386-port/patched',R.parent/'server2003-direct-v11-cas',R.parent/'server2003-direct-v12-video']}
    for project,folders in roots.items():
        for folder in folders:
            q=subprocess.run(['rg','--files',str(folder),'-g','*.dll','-g','*.DLL','-g','*.sys','-g','*.SYS','-g','*.exe','-g','*.EXE'],capture_output=True,text=True,creationflags=0x08000000)
            if q.returncode not in [0,1]:raise RuntimeError(q.stderr)
            for path in q.stdout.splitlines():paths[project,path]=None
    expected=[('push','ecx'),('mov','ecx, eax'),('mov','eax, dword ptr [esp + 4]'),('mov','dword ptr [esp + 4], ecx'),('pop','ecx')]
    rows=[];images=[];missing=[];seen={}
    for (project,name),bound in sorted(paths.items()):
        path=Path(name)
        try:raw=path.read_bytes()
        except OSError as e:missing.append(dict(project=project,path=name,error=str(e)));continue
        digest=sha(raw)
        if bound and digest!=bound:missing.append(dict(project=project,path=name,error='Source hash mismatch',expected=bound,actual=digest));continue
        key=project,digest
        if key in seen:seen[key]['aliases'].append(name);continue
        try:pe=d.pefile.PE(data=raw,fast_load=True)
        except d.pefile.PEFormatError:continue
        if pe.FILE_HEADER.Machine!=0x14c:continue
        record=dict(project=project,path=name,sha256=digest,aliases=[],code_bytes=0,matched_relays=0);seen[key]=record;images.append(record)
        for sec in pe.sections:
            if not sec.Characteristics&0x20000000:continue
            data=sec.get_data();record['code_bytes']+=len(data);pos=-1
            while True:
                pos=data.find(b'\x51',pos+1)
                if pos<0:break
                # Cheap prefilter before decoding: PUSH ECX followed by a MOV.
                if data[pos+1:pos+2] not in [b'\x89',b'\x8b']:continue
                at=sec.VirtualAddress+pos;instructions=list(d.MD.disasm(data[pos:pos+24],at,count=8))
                if [(x.mnemonic,x.op_str) for x in instructions[:5]]!=expected:continue
                length=sum(x.size for x in instructions[:5]);helper=None;status=None
                if project=='Windows2000':
                    helper=next((x for x in inv['helpers'] if x['image_sha256']==digest and x['start']<=at<x['start']+x['bytes']),None)
                    if helper:status=active.get((project,digest,helper['start']))
                elif project=='XP386':
                    possible=[(r,v) for (p,s,r),v in active.items() if p==project and s==digest and r<=at<r+512]
                    if possible:status=max(possible,key=lambda x:x[0])[1]
                rows.append(dict(project=project,image_sha256=digest,path=name,relay_RVA=at,original_bytes=data[pos:pos+length].hex(),candidate_bytes='870424',potential_bytes=length-3,helper=helper['id'] if helper else None,evidence=status or 'Decoded executable-section pattern only; entry, guard and reference closure pending',following=[f'{x.mnemonic} {x.op_str}' for x in instructions[5:]],full_context_proof=None,local_CPU_measurements=None,certified_free_bytes=0,integration_certificate=None));record['matched_relays']+=1
    put('DXTMSFT/structural-corpus.json',dict(images=images,matches=rows,unavailable=missing,counts=dict(collections.Counter(x['project'] for x in rows)),unique_images=dict(collections.Counter(x['project'] for x in images)),scope='Named local corpus only; Server2003 historical versions kept separate. No imported offsets, frequencies, proofs or CPU measurements. Decoded matches are not automatically executable/active.',certified_free_bytes=0))
    print('Structural matches',dict(collections.Counter(x['project'] for x in rows)),'images',len(images),'unavailable',len(missing),flush=True)

if __name__=='__main__':main()
