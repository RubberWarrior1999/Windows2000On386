"""Offline WIN32K pixel loop study. Run with python -B verify.py. No binary writes."""
import csv, gzip, hashlib, heapq, importlib, json, random, re, struct, sys, time
from pathlib import Path
OUT=Path(__file__).resolve().parent
ROOT=OUT.parents[3]
sys.path.insert(0,str(ROOT))
from portable_arithmetic_proofs_v56 import dependency
from perf_storage_objects_v59 import Memory
from recover_windows_v57x import FAT16
c=dependency('capstone'); md=c.Cs(c.CS_ARCH_X86,c.CS_MODE_32);md.detail=True
pefile=dependency('pefile')
z=dependency('z3');u=dependency('unicorn');x=importlib.import_module('unicorn.x86_const')
BASE=ROOT/'reports/performance-v59/windows/v65r2-consumer-b2/vm/disk.img'
P=ROOT/'reports/performance-v67'
B=0x361ec; H=B+2; T0=0x3620b; T1=0x36212; E=0x3621d
old=bytes.fromhex('741d8b068b56040fc80fcac1e808c1ea08890789570483c60883c7084975e3f745100100000074098b060fc8c1e8088907')
new=bytes.fromhex('7424ad92ad86c4c1c01086c4c1e8089286c4c1c01086c4c1e8088907e31389570483c708e2dc41234d107405498b06ebdf')
assert len(old)==len(new)==E-B==49
wide=bytes.fromhex('74288b068b560486d6c1c21086d6c1ea0886c4c1c01086c4c1e8088907e31689570483c60883c708e2d841234d107405498b06ebdc')
assert len(wide)==53
REG='eax edx ecx ebx esi edi esp ebp'.split()
def digest(b):return hashlib.sha256(b).hexdigest()
def sha(path):return digest(path.read_bytes())
def dump(name,entry):
    data=json.dumps(entry,ensure_ascii=False,indent=2,sort_keys=True).encode()+b'\n'
    (OUT/name).write_bytes(data)
    assert json.loads((OUT/name).read_bytes())==json.loads(data)
def decoded(raw,base=B):
    return [dict(at=hex(i.address),raw=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in md.disasm(raw,base)]

def source():
    fs=FAT16(BASE)
    try:raw=fs.content('/WINNT.1/SYSTEM32/WIN32K.SYS')
    finally:fs.close()
    assert digest(raw)=='414cc2568ba7f11fa58490060c947477f44d6218e6c52e01deea1bbe8a364a92'
    assert raw==(ROOT/'reports/performance-v62/active/win32k.sys').read_bytes()
    pe=pefile.PE(data=raw);base=pe.OPTIONAL_HEADER.ImageBase
    assert pe.get_data(B,49)==old and pe.get_data(B-2,2).hex()=='d1e9'
    a=0x361ba;end=0x3622b
    func=pe.get_data(a,end-a)
    assert sum(i.size for i in md.disasm(func,a))==len(func)
    highlow=[];overlap=[];entries=[];exports=[]
    for page in pe.DIRECTORY_ENTRY_BASERELOC:
        for fix in page.entries:
            if not fix.type:continue
            if a-3<=fix.rva<end:overlap.append([hex(fix.rva),fix.type])
            if fix.type==3:
                d=pe.get_dword_at_rva(fix.rva)-base
                if a<=d<end:highlow.append([hex(fix.rva),hex(d)])
    for ex in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if a<=ex.address<end:exports.append(hex(ex.address))
    # Scan all byte starts for rel32 CALL/JMP/Jcc and rel8 Jcc/JMP/LOOP/JECXZ.
    # An opcode-shaped byte in data or another instruction is NOT evidence of an entry.
    for section in pe.sections:
        if not section.Characteristics&0x20000000:continue
        data=section.get_data();start=section.VirtualAddress
        for m in re.finditer(rb'(?=[\xe8\xe9]|\x0f[\x80-\x8f])',data):
            pos=m.start();n=6 if data[pos]==15 else 5
            if pos+n>len(data):continue
            at=pos+start;d=(at+n+struct.unpack_from('<i',data,pos+n-4)[0])&0xffffffff
            if a<=d<end:entries.append([hex(at),hex(d),data[pos:pos+n].hex()])
        for at in range(max(start,a-130),min(end+128,start+len(data)-1)):
            k=at-start;op=data[k]
            if 0x70<=op<=0x7f or 0xe0<=op<=0xe3 or op==0xeb:
                d=at+2+struct.unpack_from('<b',data,k+1)[0]
                if a<=d<end:entries.append([hex(at),hex(d),data[k:k+2].hex()])
    external=[e for e in entries if not a<=int(e[0],16)<end]
    report=dict(file_sha256=digest(raw),preferred_base=hex(base),original=decoded(old),proposed=decoded(new),
                function=decoded(func,a),relocations_near_function=overlap,highlow_to_function=highlow,exports=exports,
                all_raw_relative_targets=entries,external_raw_relative_targets=external,
                external_raw_to_window=[e for e in external if B<=int(e[1],16)<E],
                scope='Raw candidate branches include mid-instruction operands. No indirect, cross-module, prefix/16-bit, distant far or symbolic debug-target completeness.')
    # Compare only the mapped executable bytes in a stopped historical snapshot.
    q=P/'original-boot/run21';j=q/'checkpoint-3.json';g=q/'checkpoint-3-RAM.gz'
    cp=json.loads(j.read_bytes());ram=gzip.decompress(g.read_bytes())
    assert sha(j)=='a94a517b684c0e2faa819fca8940d12f49150ef721d7eb17afb26a590dec10a5'
    assert digest(ram)=='8b3c8e53081dea6efb1342138cc32e13e316d4a4b0269f27b71fc62485f7a0ca'
    mem=Memory(ram,cp['phase']['CR3'])
    head=0x804815c0;ent=mem.d(head);prev=head;seen=set();matches=[]
    while ent!=head:
        assert ent not in seen and len(seen)<256 and mem.d(ent+4)==prev;seen.add(ent)
        if mem.name(ent+0x2c).lower()=='win32k.sys':matches.append([mem.d(ent+0x18),mem.d(ent+0x20)])
        prev=ent;ent=mem.d(ent)
    assert mem.d(head+4)==prev and len(matches)==1 and matches[0][0]==base
    assert mem.read(base+a,end-a)==func
    report['snapshot']=dict(archive_sha256=sha(g),checkpoint_sha256=sha(j),raw_sha256=digest(ram),
                            cr3=hex(mem.cr3),mapped_base=hex(base),mapped_size=matches[0][1],function_matches=True,
                            function_sha256=digest(func),bytes_verified=len(func))
    path=ROOT/'reports/performance-v63/profile-workload/attributed-opcode-rows.json'
    rows=json.loads(path.read_bytes());hist={}
    for at in [0x361f3,0x361f5,0x36216]:
        selected=[r for r in rows if r['module_by_address']=='win32k.sys' and r['RVA']==at]
        assert all(r['pc']==base+at and r['bytes']==pe.get_data(at,2).hex() and r['canonical_source_opcode_prefix_matches'] for r in selected)
        hist[hex(at)]=dict(rows=len(selected),UD=sum(r['UD'] for r in selected),
                           cr3_count=len(set(r['cr3'] for r in selected)),completed=None)
    report['v63_UD']=hist;report['v63_file_sha256']=sha(path)
    dump('binding.json',report)
    print('binding:',external,hist,flush=True)

def search():
    # Bounded shortest path on a one-register byte-routing grammar, low byte first.
    # Four distinct symbolic atoms and a separate constant zero. Flags are excluded here.
    start=(1,2,3,4);target=(3,2,1,0);q=[(0,(),start)];seen={};edges=0
    while q:
        cost,path,f=heapq.heappop(q)
        if f in seen:continue
        seen[f]=[cost,path];a,b,h,k=f
        if cost+2>10:continue
        ops={'86c4':(b,a,h,k),'88c4':(a,a,h,k),'88e0':(b,b,h,k),'30c0':(0,b,h,k),'30e4':(a,0,h,k),
             '0fb6c0':(a,0,0,0),'0fb6c4':(b,0,0,0),'0fb7c0':(a,b,0,0)}
        for n in (1,2,3):
            suffix='%02x'%(n*8)
            ops['c1c8'+suffix]=f[n:]+f[:n]
            ops['c1e8'+suffix]=f[n:]+(0,)*n
            ops['c1e0'+suffix]=(0,)*n+f[:-n]
        for op,g in ops.items():
            if cost+len(op)//2>10:continue
            assert edges<6000
            edges+=1
            if g not in seen and cost+len(op)//2<=10:
                heapq.heappush(q,(cost+len(op)//2,path+(op,),g))
    assert seen[target][0]<=10 and edges<=6000
    dump('byte-search.json',dict(initial=start,target=target,minimum_bytes_in_grammar=seen[target][0],
         example=seen[target][1],states=len(seen),edges=edges,byte_limit=10,grammar_opcodes=sorted(ops),
         flags_modeled=False,global_lower_bound=False,
         scope='Single-register routing only. The CFG candidate separately checks SHR output flags.'))
    print('byte grammar:',seen[target],edges,flush=True)

# Exact-byte symbolic interpreter restricted to the three local segments.
def bv(n):return z.BitVecVal(n,32)
def v(n):return z.BitVec(n,32)
def lo(a,k):return z.Extract(k+7,k,a)
def swap(a):return z.Concat(z.Extract(31,16,a),lo(a,0),lo(a,8))
def reverse(a):return z.Concat(*(lo(a,k) for k in (0,8,16,24)))
def flags(y,cf,of):
    parity=z.BoolVal(True)
    for b in range(8):parity=z.Xor(parity,z.Extract(b,b,y)==1)
    return dict(sf=y<0,zf=y==0,pf=parity,cf=cf,of=of)
def segment(candidate,stage,back=False,odd=False,df=False):
    raw=wide if candidate==2 else new if candidate else old
    code={i.address:i for i in md.disasm(raw,B)}
    r={n:v(n) for n in REG};zf=z.Bool('initial_ZF')
    tail=T1+4 if candidate==2 else T1 if candidate else T0
    ip=dict(entry=B,pair=H,tail=tail)[stage]
    stop=dict(entry=tail if back else H,pair=H if back else tail,tail=E+len(raw)-49)[stage]
    trace=[];reads=0;pred=[];path=[];outflags=None
    def mem(kind,addr,value=None):
        nonlocal reads
        if kind=='R':value=v('read%d'%reads);reads+=1
        trace.append((kind,addr,4,value))
        return value
    for steps in range(35):
        assert ip in code,hex(ip)
        i=code[ip];op=i.bytes.hex();path.append(hex(ip));ip+=i.size
        if op in ('741d','7424','7428','7409','7405','75e3','e2dc','e313','ebdf','e2d8','e316','ebdc'):
            if op.startswith('e2'):r['ecx']-=1
            if op.startswith('eb'):take=True;cond=z.BoolVal(True)
            elif op.startswith('e3'):take=stage=='tail';cond=r['ecx']==0
            elif op.startswith('e2'):take=back;cond=r['ecx']!=0
            elif op=='75e3':take=back;cond=z.Not(zf)
            else:take=back if stage=='entry' else not odd;cond=zf
            pred.append(cond if take else z.Not(cond))
            if take:ip=i.operands[0].imm
        elif op=='ad':
            r['eax']=mem('R',r['esi']);r['esi']+=-4 if df else 4
        elif op=='8b06':r['eax']=mem('R',r['esi'])
        elif op=='8b5604':r['edx']=mem('R',r['esi']+4)
        elif op=='92':r['eax'],r['edx']=r['edx'],r['eax']
        elif op=='86c4':r['eax']=swap(r['eax'])
        elif op=='86d6':r['edx']=swap(r['edx'])
        elif op=='c1c010':r['eax']=z.RotateLeft(r['eax'],16)
        elif op=='c1c210':r['edx']=z.RotateLeft(r['edx'],16)
        elif op=='0fc8':r['eax']=reverse(r['eax'])
        elif op=='0fca':r['edx']=reverse(r['edx'])
        elif op in ('c1e808','c1ea08'):
            key='eax' if op=='c1e808' else 'edx'
            a=r[key];r[key]=z.LShR(a,8);zf=r[key]==0
            outflags=flags(r[key],z.Extract(7,7,a)==1,None)
        elif op=='8907':mem('W',r['edi'],r['eax'])
        elif op=='895704':mem('W',r['edi']+4,r['edx'])
        elif op=='83c608':r['esi']+=8
        elif op=='83c708':r['edi']+=8;zf=r['edi']==0
        elif op=='49':r['ecx']-=1;zf=r['ecx']==0
        elif op=='41':r['ecx']+=1;zf=r['ecx']==0
        elif op in ('f7451001000000','234d10'):
            val=mem('R',r['ebp']+16)
            if op=='234d10':r['ecx']=r['ecx']&val;y=r['ecx']
            else:y=val&1
            zf=y==0;outflags=flags(y,z.BoolVal(False),z.BoolVal(False))
        else:raise AssertionError(op)
        if ip==stop:break
    assert ip==stop
    return dict(r=r,t=trace,p=z.And(*pred),path=path,flags=outflags,zf=zf)
def mismatch(a,b,checkflags=False):
    diff=[a['r'][k]!=b['r'][k] for k in REG]
    assert len(a['t'])==len(b['t'])
    for (ka,aa,wa,va),(kb,ab,wb,vb) in zip(a['t'],b['t']):
        assert ka==kb and wa==wb==4
        diff.extend([aa!=ab,va!=vb])
    if checkflags:
        for key,val in a['flags'].items():
            if val is not None:diff.append(val!=b['flags'][key])
    return z.Or(*diff)
def proofs():
    proofdir=OUT/'smt';proofdir.mkdir(exist_ok=True)
    begin=time.monotonic()
    rows=[];paths=[]
    def check(name,condition,want):
        assert len(rows)<24 and time.monotonic()-begin<25
        s=z.Solver();s.set(timeout=750);s.add(condition)
        data=s.to_smt2().encode();h=digest(data);(proofdir/(h+'.smt2')).write_bytes(data)
        result=str(s.check())
        rows.append(dict(name=name,query_sha256=h,expected=want,result=result,
                         counterexample=str(s.model()) if result=='sat' else None,
                         reason=s.reason_unknown() if result=='unknown' else None))
        dump('smt.json',dict(version=z.get_version_string(),queries=rows,paths=paths))
        assert result==want,(name,result,want)
    n=v('ecx');incoming=z.Bool('initial_ZF');sel=v('read0')
    for stage,back,odd,pre in [
        ('entry',True,False,z.And(n==0,incoming)),('entry',False,False,z.And(n!=0,z.Not(incoming))),
        ('pair',True,False,z.UGT(n,bv(1))),('pair',False,False,n==1),
        ('tail',False,False,z.And(n==0,sel&1==0)),('tail',False,True,z.And(n==0,sel&1!=0))]:
        a,b=[segment(k,stage,back,odd) for k in (False,True)]
        label=stage+('_taken' if back else '_other')+('_odd' if odd else '')
        paths.append(dict(label=label,source=a['path'],candidate=b['path'],
                          events=[r[0] for r in a['t']]))
        check(label+'_feasible',z.And(pre,a['p'],b['p']),'sat')
        check(label+'_bad_path_or_mismatch',z.And(pre,z.Or(z.Not(a['p']),z.Not(b['p']),
              mismatch(a,b,stage=='tail'))),'unsat')
    count=v('original_count')
    check('SHR_ZF_establishes_entry_partition',z.Or((z.LShR(count,1)==0)!=(z.ULT(count,bv(2))),
              z.UGT(z.LShR(count,1),bv(0x7fffffff))),'unsat')
    check('pair_strict_unsigned_decrease',z.And(n!=0,z.UGE(n-1,n)),'unsat')
    a=segment(False,'pair',False);b=segment(True,'pair',False);d=segment(True,'pair',False,df=True)
    check('DF_set_second_address_diverges',z.And(n==1,a['p'],d['p'],a['t'][1][1]!=d['t'][1][1]),'sat')
    check('ZF_differs_at_pair_cut_dead',z.And(n==1,a['p'],b['p'],a['zf']!=b['zf']),'sat')
    a,b=[segment(k,'tail',odd=True) for k in (False,True)]
    check('direct_tail_entry_with_nonzero_ECX_not_valid',z.And(n!=0,a['p'],z.Not(b['p'])),'sat')
    check('dropping_second_swap_changes_pixel',z.LShR(z.RotateLeft(swap(sel),16),8)!=z.LShR(reverse(sel),8),'sat')
    check('narrow_test_can_suppress_page_fault',z.And((v('ebp')+16)&4095==4095,
               z.ULT(v('ebp'),bv(0x7ffff000))),'sat')
    print('solver:',len(rows),'queries',flush=True)

C=0x100000+B; M=0x200000;SIZE=0x7000;SEED=0x361ec
RID={r:getattr(x,'UC_X86_REG_'+r.upper()) for r in REG}
# The two undefined flags at the end of a non-unit SHR are excluded, AF only for AND/TEST.
def defined(odd):return 0xffffffff & ~(0x10 | (0x800 if odd else 0))
class Bench:
    def __init__(self,code):
        self.end=C+len(code)
        m=self.m=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32)
        m.mem_map(C&~4095,4096);m.mem_write(C-2,b'\xd1\xe9'+code)
        m.mem_protect(C&~4095,4096,u.UC_PROT_EXEC|u.UC_PROT_READ)
        m.mem_map(M,SIZE,u.UC_PROT_READ|u.UC_PROT_WRITE)
        m.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.normal)
        m.hook_add(u.UC_HOOK_MEM_READ_PROT|u.UC_HOOK_MEM_WRITE_PROT,self.denied)
    def normal(self,m,kind,address,size,value,data):
        op='W' if kind==u.UC_MEM_WRITE else 'R'
        val=value&0xffffffff if op=='W' else int.from_bytes(m.mem_read(address,size),'little')
        self.log.append((op,address,size,val))
    def denied(self,m,kind,address,size,value,data):
        self.faults.append(dict(op='W' if kind==u.UC_MEM_WRITE_PROT else 'R',address=address,size=size,
                               rva=hex(m.reg_read(x.UC_X86_REG_EIP)-C+B),
                               esi=m.reg_read(RID['esi']),edi=m.reg_read(RID['edi']),ecx=m.reg_read(RID['ecx'])))
        return False
    def run(self,regs,flags,mem,block=None):
        self.log=[];self.faults=[];m=self.m
        m.mem_write(M,bytes(mem))
        for key in REG:m.reg_write(RID[key],regs[key])
        m.reg_write(x.UC_X86_REG_EFLAGS,flags)
        if block is not None:
            page=block&~4095
            m.mem_protect(page,4096,u.UC_PROT_NONE)
        try:m.emu_start(C-2,self.end,count=8192)
        except u.UcError as err:
            assert block is not None and err.errno in (u.UC_ERR_READ_PROT,u.UC_ERR_WRITE_PROT)
            assert len(self.faults)==1 and self.faults[0]['address']==block
            fault_ip=m.reg_read(x.UC_X86_REG_EIP)
            assert hex(fault_ip-C+B)==self.faults[0]['rva']
            m.mem_protect(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
            m.emu_start(fault_ip,self.end,count=8192)
        assert len(self.faults)==int(block is not None) and m.reg_read(x.UC_X86_REG_EIP)==self.end
        return ({k:m.reg_read(RID[k]) for k in REG},m.reg_read(x.UC_X86_REG_EFLAGS),
                bytes(m.mem_read(M,SIZE)),self.log,self.faults)
def model(r,flags,mem):
    # Independent little-endian oracle. All loads happen at their original point;
    # [EBP+16] may alias the destination and its final parity can differ.
    r=r.copy();mem=bytearray(mem);trace=[]
    def read(a):
        w=struct.unpack_from('<I',mem,a-M)[0]
        trace.append(('R',a,4,w));return w
    def write(a,w):
        trace.append(('W',a,4,w));struct.pack_into('<I',mem,a-M,w)
    def color(w):return int.from_bytes(w.to_bytes(4,'little')[:3],'big')
    for _ in range(r['ecx']//2):
        left=read(r['esi']);right=read(r['esi']+4)
        r['eax']=color(left);r['edx']=color(right)
        write(r['edi'],r['eax']);write(r['edi']+4,r['edx'])
        r['esi']+=8;r['edi']+=8
    r['ecx']=0;odd=read(r['ebp']+16)&1
    if odd:
        last=read(r['esi']);r['eax']=color(last);write(r['edi'],r['eax'])
        cf=(last>>31)&1;final=r['eax']
    else:cf=final=0
    # CF for SHR 8 is bit 7 of the byte-reversed value, bit 31 of the source.
    fl=(flags&~0x8d5)|cf|((final==0)<<6)|(((final&255).bit_count()%2==0)<<2)
    return r,fl,bytes(mem),trace,odd
def fixture(seed,n,src,dst,arg):
    rng=random.Random(seed);mem=bytearray(rng.randbytes(SIZE))
    r={key:rng.getrandbits(32) for key in REG}
    r.update(esp=M+0x6000,ebp=arg-16,esi=src,edi=dst,ecx=n)
    flags=2|(rng.getrandbits(32)&0xad5)
    struct.pack_into('<I',mem,arg-M,n)
    return r,flags,mem
def differential():
    engines=[Bench(a) for a in [old,new]]
    rng=random.Random(SEED);summary={};record=[];checksum=hashlib.sha256()
    patterns=['separate','same','plus4','minus4','plus1','minus3','arg_dest','arg_source','cross_source','cross_dest','cross_arg','unaligned']
    for idx in range(480):
        p=patterns[idx%len(patterns)]
        n=(idx//len(patterns)) if idx<144 else rng.randrange(65)
        src=M+0x1800;dst=M+0x3800;arg=M+0x5100
        if p=='same':dst=src
        elif p=='plus4':dst=src+4
        elif p=='minus4':dst=src-4
        elif p=='plus1':dst=src+1
        elif p=='minus3':dst=src-3
        elif p=='arg_dest':arg=dst
        elif p=='arg_source':arg=src
        elif p=='cross_source':src=M+0x1fff
        elif p=='cross_dest':dst=M+0x3ffd
        elif p=='cross_arg':arg=M+0x5ffe
        elif p=='unaligned':src+=3;dst+=1;arg+=2
        sample=fixture(SEED+idx,n,src,dst,arg)
        a,b=[e.run(*sample) for e in engines];ref=model(*sample);mask=defined(ref[4])
        for result in [a,b]:
            assert result[0]==ref[0] and not ((result[1]^ref[1])&mask) and result[2]==ref[2],(idx,p,n)
            assert result[3]==ref[3],(idx,p,n,result[3][:6],ref[3][:6])
        h=digest(json.dumps([a[0],a[1]&mask,digest(a[2]),a[3]],sort_keys=True).encode())
        checksum.update(bytes.fromhex(h))
        record.append([idx,p,n,ref[4],len(a[3]),h])
        case=summary.setdefault(p,dict(cases=0,events=0,parity_changed=0))
        case['cases']+=1;case['events']+=len(a[3]);case['parity_changed']+=int((n&1)!=ref[4])
    with (OUT/'differential.csv').open('w',encoding='utf-8',newline='') as f:
        w=csv.writer(f);w.writerow(['case','layout','count','actual_odd','events_per_variant','state_memory_trace_sha256']);w.writerows(record)
    # Force one aligned protected access per case, then restore that page and resume the exact fault PC.
    s=M+0x1200;d=M+0x3200;q=M+0x5400
    faults=[]
    for label,n,src,dst,arg,blocked in [
        ('pair_read_first',2,s,d,q,s),('pair_read_second',2,M+0x1ffc,d,q,M+0x2000),
        ('pair_write_first',2,s,d,q,d),('pair_write_second',2,s,M+0x3ffc,q,M+0x4000),
        ('tail_test_after_pair',3,s,d,q,q),('tail_test_zero',0,s,d,q,q),
        ('tail_read',1,s,d,q,s),('tail_write',1,s,d,q,d),
        ('tail_read_after_pair',3,M+0x1ff8,d,q,M+0x2000),
        ('tail_write_after_pair',3,s,M+0x3ff8,q,M+0x4000)]:
        sample=fixture(SEED+777,n,src,dst,arg);ref=model(*sample);mask=defined(ref[4])
        a,b=[e.run(*sample,block=blocked) for e in engines]
        for r in (a,b):
            assert r[0]==ref[0] and not ((r[1]^ref[1])&mask) and r[2]==ref[2],label
        assert all(a[4][0][k]==b[4][0][k] for k in ['op','address','size'])
        faults.append(dict(case=label,source=a[4][0],candidate=b[4][0],resumed_to_oracle=True))
    sample=fixture(SEED,2,s,d,q)
    a,b=[e.run(sample[0],sample[1]|0x400,sample[2]) for e in engines]
    assert a[3][1][1]!=b[3][1][1] and a[2]!=b[2]
    dump('differential.json',dict(seed=SEED,unicorn=u.__version__,cases=len(record),summary=summary,
         aggregate=checksum.hexdigest(),fault_cases=faults,
         negative_DF1=dict(source_second_read=hex(a[3][1][1]),candidate_second_read=hex(b[3][1][1]),
                           source_ESI=hex(a[0]['esi']),candidate_ESI=hex(b[0]['esi']),memory_diverged=True),
         scope='Unicorn abstract 32-bit, flat ordinary mapped RAM, no live Windows #UD, no atomicity or privileged recovery claim; protected aligned accesses only for forced faults.'))
    print('differential:',len(record),'faults:',len(faults),flush=True)

def callers():
    path=ROOT/'reports/performance-v62/active/win32k.sys'
    assert sha(path)=='414cc2568ba7f11fa58490060c947477f44d6218e6c52e01deea1bbe8a364a92'
    pe=pefile.PE(str(path))
    # Four E8 candidates from the independent raw scan. Bounds are hypotheses.
    roots=[(0xe6fb2,0xe7036,0xe7069),(0x1054c6,0x10591e,0x105a72),
           (0x105bdf,0x1062f4,0x1065ca),(0x106700,0x106f10,0x1072ad)]
    results=[]
    def closure(start,edges):
        seen=set();todo=[start]
        while todo:
            node=todo.pop()
            if node not in seen:seen.add(node);todo.extend(edges.get(node,[]))
        return seen
    for start,at,end in roots:
        source=pe.get_data(start,end+3-start)
        assert source.startswith(b'\x55\x8b\xec')
        ins={i.address:i for i in md.disasm(source,start)}
        assert ins[at].mnemonic=='call' and ins[at].operands[0].imm==0x361ba
        assert ins[end].mnemonic=='ret'
        edges={};prev={};exits={}
        for addr,i in ins.items():
            out=[]
            if i.mnemonic!='jmp' and not i.group(c.CS_GRP_RET):out.append(addr+i.size)
            if i.group(c.CS_GRP_JUMP) or i.mnemonic.startswith('loop'):
                out.append(i.operands[0].imm if i.operands[0].type==c.x86.X86_OP_IMM else None)
            for dest in out:
                if dest not in ins:
                    exits[addr]=hex(dest) if dest is not None else 'indirect'
                    continue
                edges.setdefault(addr,[]).append(dest);prev.setdefault(dest,[]).append(addr)
        reachable=closure(start,edges);ancestors=closure(at,prev);active=reachable&ancestors
        calls=[ins[a] for a in sorted(active) if a!=at and ins[a].mnemonic=='call']
        changers=[hex(a) for a in sorted(active) if ins[a].mnemonic in ('std','cld','popf','popfd','iret','iretd','int','int3')]
        results.append(dict(start=hex(start),call=hex(at),end=hex(end),source_sha256=digest(source),
                            normal_reachable=at in reachable,modeled_path_nodes=len(active),
                            exceptional_or_df_ops=changers,
                            intervening_calls=[dict(at=hex(i.address),target=i.op_str) for i in calls],
                            unresolved_edges={hex(a):exits[a] for a in sorted(reachable&exits.keys())},
                            evidence=decoded(pe.get_data(at-0,5),at)))
    false=[]
    for off,inside in [(0x361ab,0x361ad),(0x361e4,0x361e5),(0x361e7,0x361e8),(0x36209,0x3620a)]:
        i=next(md.disasm(pe.get_data(off,15),off))
        assert off<inside<off+i.size
        false.append(dict(raw_match=hex(inside),containing_instruction=hex(off),bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str))
    dump('callers.json',dict(paths=results,embedded_in_other_instructions=false,
                            scope='Hypothetical nearest prologues, linear boundaries, normal edges to a chosen RET. Unresolved exits, indirect entries, exceptions and intervening callee contracts remain open.'))
    print('caller hypotheses',[(r['normal_reachable'],r['modeled_path_nodes'],len(r['intervening_calls']),r['exceptional_or_df_ops'],len(r['unresolved_edges'])) for r in results],flush=True)

def alternative():
    # Independent sized alternative, never written to the PE. No implicit string instructions.
    assert all(i.mnemonic not in ('lodsd','std','cld','popfd') for i in md.disasm(wide,B))
    rows=[];n=v('ecx');incoming=z.Bool('initial_ZF');sel=v('read0')
    proofdir=OUT/'smt';proofdir.mkdir(exist_ok=True)
    for stage in ('entry','pair','tail'):
        possibilities=[]
        for take in (False,True):
            back=take and stage!='tail';odd=take and stage=='tail'
            pre=dict(entry=z.And(n==0,incoming) if take else z.And(n!=0,z.Not(incoming)),
                     pair=z.UGT(n,bv(1)) if take else n==1,
                     tail=z.And(n==0,sel&1==(1 if take else 0)))[stage]
            a,b=[segment(k,stage,back,odd,True) for k in (0,2)]
            possibilities.append(z.And(pre,z.Or(z.Not(a['p']),z.Not(b['p']),mismatch(a,b,stage=='tail'))))
        s=z.Solver();s.set(timeout=750);s.add(z.Or(*possibilities))
        data=s.to_smt2().encode();h=digest(data);(proofdir/(h+'.smt2')).write_bytes(data)
        res=str(s.check());rows.append(dict(stage=stage,query_sha256=h,result=res))
        dump('alternative.json',dict(queries=rows))
        assert res=='unsat'
    engines=[Bench(code) for code in (old,wide)]
    stats=[];h=hashlib.sha256()
    for idx in range(96):
        n=idx//2;df=idx%2;dst=M+0x1201 if idx%3==0 else M+0x3300
        regs,fl,mem=fixture(SEED+1000+idx,n,M+0x1200,dst,M+0x5500)
        fl|=df<<10
        ref=model(regs,fl,mem);mask=defined(ref[4])
        for engine in engines:
            r=engine.run(regs,fl,mem)
            assert r[0]==ref[0] and not ((r[1]^ref[1])&mask) and r[2:4]==ref[2:4]
        h.update(json.dumps([r[0],r[1]&mask,digest(r[2]),r[3]],sort_keys=True).encode())
    dump('alternative.json',dict(queries=rows,candidate=decoded(wide),df0=48,df1=48,aggregate=h.hexdigest(),
         needed=53,available=49,shortfall=4,eligible_in_place=False,
         reason='Next four bytes are live MOV ECX,EBX and the start of a CALL. Artificial contiguous bench only.'))
    print('wide 53 B:',len(rows),'SMT, 96 comparisons',flush=True)

def index():
    data=lambda file:json.loads((OUT/file).read_bytes())
    core=data('smt.json')['queries'];ext=data('alternative.json')['queries']
    for query in core+ext:
        h=query['query_sha256']
        assert sha(OUT/'smt'/(h+'.smt2'))==h
    assert [sum(r['result']==kind for r in core+ext) for kind in ('sat','unsat')]==[11,11]
    d=data('differential.json')
    assert d['cases']==480 and len(d['fault_cases'])==10
    assert not data('binding.json')['external_raw_to_window']
    catalog=[]
    for label,b,desc in [('reference',old,'Requires BSWAP or #UD handling'),
                         ('compact',new,'DF=0 for pairs. Fault observers and callers open.'),
                         ('explicit',wide,'DF-independent, four bytes too long.')]:
        catalog.append(dict(label=label,bytes=len(b),sha256=digest(b),hex=b.hex(),
                     vs_naive_expansion=64-len(b) if b!=old else None,profile='experimental isolated',
                     delta_vs_source=len(b)-len(old),cycles=None,authorized_free_bytes=0,
                     reused_in_image=0,real_reduction=0,integrated=False,scope=desc))
    dump('catalog.json',catalog)
    with (OUT/'catalog.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(catalog[0]));w.writeheader();w.writerows(catalog)
    dump('status.json',dict(result='CONDITIONAL_IN_PLACE_49; EXPLICIT_53_TOO_LARGE',
             proof_total=len(core+ext),source_sha256=sha(Path(__file__)),windows_integrated=False,
             windows_live_test=False,measured_cycles=None,pe_bytes_written=0,
             total_events_per_variant=sum(i['events'] for i in d['summary'].values()),
             raw_bytes_avoided_vs_naive_lowering=15,reusable_bytes=0,
             dependencies={p:sha(ROOT/p) for p in ('perf_storage_objects_v59.py','portable_arithmetic_proofs_v56.py','recover_windows_v57x.py','optimization_policy_v55.json')},
             packages=dict(capstone=c.__version__,unicorn=u.__version__,pefile=pefile.__version__,z3=z.get_version_string())))
    files=[i for i in OUT.iterdir() if i.is_file() and i.name!='SHA256SUMS.txt']+list((OUT/'smt').glob('*.smt2'))
    (OUT/'SHA256SUMS.txt').write_text(''.join(f'{sha(i)}  {i.relative_to(OUT).as_posix()}\n' for i in sorted(files)),encoding='ascii')
    print('index',len(files),'artifacts',flush=True)
if __name__=='__main__':
    # A replay never overwrites evidence.
    OUT=OUT/('replay-'+str(time.time_ns()));OUT.mkdir(exist_ok=False)
    print(OUT,flush=True)
    source();search();proofs();differential();callers();alternative();index()





