"""Checkpointed, source-bound permutation search across five project corpora."""
import argparse,collections,gc,json,re,struct,subprocess,time
from pathlib import Path
from active_helpers_v58 import R,read,sha,dependency
from contracts_v61 import OUT,put,prove,execute
import direct_386_backend as d
import flag_grammar as G
FOLDER='DXTMSFT/permutation-corpus-v62/'

def corpus():
    previous=read(OUT/'DXTMSFT/structural-corpus.json');images=[dict(project=x['project'],path=x['path'],sha256=x['sha256']) for x in previous['images']]
    roots=[R.parent/'xp486-cpuid/expanded',R.parent/'xp486-cpuid/candidate-v3',R.parent/'486-optimization-lab/native-restoration-r6/payloads',R.parent/'486-optimization-lab/native-restoration-r6/reserved-span-payloads']
    for root in roots:
        if not root.is_dir():continue
        q=subprocess.run(['rg','--files',str(root),'-g','*.dll','-g','*.DLL','-g','*.sys','-g','*.SYS','-g','*.exe','-g','*.EXE'],capture_output=True,text=True,creationflags=0x08000000);assert q.returncode in [0,1]
        images.extend(dict(project='XP486',path=p,sha256=None) for p in q.stdout.splitlines())
    # Each project receives a turn before any project consumes the next round.
    matched={x['image_sha256'] for x in previous['matches']}
    groups=collections.defaultdict(collections.deque)
    for item in sorted(images,key=lambda x:(x['sha256'] not in matched,x['path'])):groups[item['project']].append(item)
    queue=[]
    while any(groups.values()):
        for project in ['Windows2000','Win2k','Windows 2000','NT4','XP386','XP486','Server2003']+sorted(set(groups)-{'Windows2000','Win2k','Windows 2000','NT4','XP386','XP486','Server2003'}):
            if groups[project]:queue.append(groups[project].popleft())
    return queue

def matches(raw,pe):
    cs=dependency('capstone');rows=[]
    # Three register MOVs: optional USE32 operand-size override, byte or word/dword.
    mov=rb'(?:\x66?[\x89\x8b][\xc0-\xff]|[\x88\x8a][\xc0-\xff])'
    register=re.compile(b'(?=('+mov*3+b'))')
    stack=re.compile(rb'(?=([\x50-\x57][\x89\x8b][\xc0-\xff]\x8b.[\x24\x64\xa4\xe4](?:\x04|\x04\x00\x00\x00)\x89.[\x24\x64\xa4\xe4](?:\x04|\x04\x00\x00\x00)[\x58-\x5f]))')
    for section in pe.sections:
        if not section.Characteristics&0x20000000:continue
        data=section.get_data()
        for match in register.finditer(data):
            pos=match.start();at=section.VirtualAddress+pos;ins=list(d.MD.disasm(match.group(1),at))
            if len(ins)!=3 or any(i.mnemonic!='mov' or len(i.operands)!=2 or any(o.type!=cs.x86.X86_OP_REG for o in i.operands) for i in ins):continue
            pairs=[tuple(i.reg_name(o.reg) for o in i.operands) for i in ins];(temp,a),(a2,b),(b2,temp2)=pairs
            if a2!=a or b2!=b or temp2!=temp or len({temp,a,b})!=3 or any(x in ['esp','sp'] for x in [temp,a,b]):continue
            width=ins[0].operands[0].size
            if any(o.size!=width for i in ins for o in i.operands):continue
            code=d.asm(f'xchg {a},{b};mov {temp},{b}',at);original=b''.join(i.bytes for i in ins)
            rows.append(dict(family='register_swap_preserve_temporary',RVA=at,old=original.hex(),new=code.hex(),potential_bytes=len(original)-len(code),registers=dict(temporary=temp,a=a,b=b),width=width*8,mode=32,implicit_LOCK=False,following_bytes=data[pos+len(original):pos+len(original)+32].hex(),entry_evidence='Executable-section decoded match; CFG/indirect entries and references not yet certified'))
        for match in stack.finditer(data):
            pos=match.start();at=section.VirtualAddress+pos;ins=list(d.MD.disasm(match.group(1),at))
            if len(ins)!=5 or [i.mnemonic for i in ins]!=['push','mov','mov','mov','pop']:continue
            try:
                temp=ins[0].reg_name(ins[0].operands[0].reg);a=ins[1].reg_name(ins[1].operands[1].reg)
                if ins[1].reg_name(ins[1].operands[0].reg)!=temp or ins[2].reg_name(ins[2].operands[0].reg)!=a or ins[3].reg_name(ins[3].operands[1].reg)!=temp or ins[4].reg_name(ins[4].operands[0].reg)!=temp:continue
                if a=='esp' or temp=='esp' or a==temp:continue
                for instruction,operand in [(ins[2],ins[2].operands[1]),(ins[3],ins[3].operands[0])]:
                    if operand.type!=cs.x86.X86_OP_MEM or operand.size!=4 or instruction.reg_name(operand.mem.base)!='esp' or operand.mem.index or operand.mem.disp!=4:raise ValueError()
            except (ValueError,IndexError):continue
            original=b''.join(i.bytes for i in ins);code=d.asm(f'xchg {a},[esp]',at)
            rows.append(dict(family='stack_relay',RVA=at,old=original.hex(),new=code.hex(),potential_bytes=len(original)-len(code),registers=dict(temporary=temp,swapped=a),width=32,mode=32,implicit_LOCK=True,following_bytes=data[pos+len(original):pos+len(original)+32].hex(),entry_evidence='Decoded pattern only; stack observer and recovery contract required',integration_certificate=None))
    return rows

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--max-seconds',type=int,default=240);a=ap.parse_args();start=time.monotonic();queue=corpus();seen=set();records=[];skipped=[];z=dependency('z3');cs=dependency('capstone');completed=0
    model_sha=sha(Path(__file__).read_bytes())
    index_path=OUT/FOLDER/'input-index.json';index=read(index_path) if index_path.exists() else {}
    cached={(r['project'],r['image_sha256']):r for r in [read(p) for p in (OUT/FOLDER/'images').glob('*.json')]}
    # Import old checkpoints without repeating their SMT proofs. No certificate is imported.
    for (project,digest),record in cached.items():
        path=Path(record['path']);key=project+'|'+str(path)
        if key not in index and path.exists():
            st=path.stat();index[key]=dict(size=st.st_size,mtime_ns=st.st_mtime_ns,sha256=digest,status='cached_source_requires_rehash_before_integration')
    def done(item):
        path=Path(item['path']);entry=index.get(item['project']+'|'+str(path))
        if not entry:return bool(item['sha256'] and (item['project'],item['sha256']) in cached)
        if not path.exists():return False
        st=path.stat();return entry['size']==st.st_size and entry['mtime_ns']==st.st_mtime_ns
    pending=[item for item in queue if not done(item)];initial_pending=len(pending)
    for item in pending:
        if time.monotonic()-start>a.max_seconds:break
        path=Path(item['path'])
        if not path.exists():skipped.append(dict(**item,reason='SOURCE_UNAVAILABLE'));continue
        if path.stat().st_size>64<<20:skipped.append(dict(**item,reason='FILE_RESOURCE_LIMIT_64MiB'));continue
        blob=path.read_bytes();digest=sha(blob);st=path.stat()
        if item['sha256'] and item['sha256']!=digest:skipped.append(dict(**item,reason='IMAGE_HASH_CHANGED',actual=digest));continue
        key=(item['project'],digest)
        index[item['project']+'|'+str(path)]=dict(size=st.st_size,mtime_ns=st.st_mtime_ns,sha256=digest,status='content_examined')
        if key in seen:continue
        seen.add(key);cache=OUT/FOLDER/'images'/f'{item["project"]}-{digest}.json'
        if cache.exists():record=read(cache);assert record['image_sha256']==digest
        else:
            try:pe=d.pefile.PE(data=blob,fast_load=True)
            except d.pefile.PEFormatError:continue
            if pe.FILE_HEADER.Machine!=0x14c:continue
            found=matches(blob,pe)
            for row in found:
                if row['family']=='register_swap_preserve_temporary':
                    row['proof']=prove('joint-register-permutation-'+row['old']+'-'+row['new'],G.different(execute(row['old'],z,cs),execute(row['new'],z,cs),z),z,dict(scope='All full GPRs and flags; original temporary output is retained. Instruction fetch, entry closure and local performance remain separate'),'unsat')
                row['local_CPU_measurements']=None;row['integration_certificate']=None;row['certified_bytes']=0
            record=dict(project=item['project'],path=str(path),image_sha256=digest,matches=found,source_bytes=len(blob),source_model_sha256=model_sha);put(FOLDER+'images/'+cache.name,record);pe.close()
        records.append(record);completed+=1
        if completed%25==0:
            put(FOLDER+'input-index.json',index)
            put(FOLDER+'progress.json',dict(images_examined=completed,queue=len(queue),elapsed=time.monotonic()-start,counts=dict(collections.Counter(r['project'] for r in records)),last=str(path)));print('Permutation corpus',completed,'images',flush=True);gc.collect()
    # Checkpoints, not the current batch alone, determine the persistent inventory.
    put(FOLDER+'input-index.json',index)
    remaining=sum(not done(item) for item in queue)
    all_records=[read(p) for p in (OUT/FOLDER/'images').glob('*.json')];summary=dict(queued_images=len(queue),cached_unique_images=len(all_records),this_run_images=completed,initial_pending_paths=initial_pending,remaining_paths=remaining,resource_budget_seconds=a.max_seconds,elapsed_seconds=time.monotonic()-start,needs_resume=bool(remaining),skipped=skipped,counts=dict(collections.Counter((r['project']+':'+m['family']) for r in all_records for m in r['matches'])),image_counts=dict(collections.Counter(r['project'] for r in all_records)),certified_bytes=0,scope='USE32 PE corpus only; partial 8/16-bit register lanes retained. No historical certificate or measurement transfer; no reachability inferred merely from bytes. Stat index is only a scheduling hint: rehash source before any integration.')
    put(FOLDER+'summary.json',summary);print(json.dumps(summary),flush=True)

if __name__=='__main__':main()
