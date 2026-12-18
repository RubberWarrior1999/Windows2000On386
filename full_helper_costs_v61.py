"""Private PIT ROM: complete active helper paths and flag windows, five CPUs."""
import argparse,inspect,json,struct,subprocess,sys,statistics
from pathlib import Path
from contracts_v61 import OUT,put
from active_helpers_v58 import R,read,sha
import constant_costs_v56 as c
import direct_386_backend as d
import build_user_atomics_v35 as user
CPUS=['am386-dx40','intel-dx2-66','intel-dx4-100','amd-am5x86-133','amd-am5x86-160']
BASE=0x100000;DATA=0x87000
UNROLL=1

def forms():
    inv=read(R/'reports/helper-closure-v59/inventory.json');ims={i['image_sha256']:i for i in inv['images']};hs={h['id']:h for h in inv['helpers']};proposals=read(R/'reports/atomic-graph-v60/local-space-cross-reference.json')['inline_demands'];sites={s['id']:s for s in inv['sites']};blobs=[];items=[]
    for n,p in enumerate(proposals):
        s=sites[p['site']];h=hs[s['helper']];raw=Path(ims[s['image_sha256']]['path']).read_bytes();assert sha(raw)==s['image_sha256'];pe=d.pefile.PE(data=raw,fast_load=True)
        native=bytes.fromhex(s['disk']);new=native.replace(b'\x0f\xc1',b'\x01',1);assert len(new)==len(native)-1
        # Two NT sites share the same source image but have disjoint bodies.
        blobs.extend([(BASE+h['start'],pe.get_data(h['start'],h['bytes'])),(BASE+s['rva'],bytes.fromhex(s['effective'])),(BASE+s['rva']+len(native),b'\xc3'),(0x24000+n*0x100,new+b'\xc3')])
        old=f'mov ecx,{DATA};call {BASE+s["rva"]}';alt=f'mov ecx,{DATA};call {0x24000+n*0x100}'
        items.append(dict(name=p['module']+'-'+hex(s['rva']),old=old,new=alt,kind='full_helper_vs_inline',old_body_bytes=h['bytes'],new_body_bytes=len(new),source_site=p['site'],scope='Complete installed jump, helper admission/context save/restore, continuation and common laboratory CALL; successful resident RW RAM only'))
    h=max(inv['helpers'],key=lambda h:len(h['sites']));guard=next(g for g in read(R/'reports/atomic-graph-v60/signature-contracts.json')['signatures'] if g['source_helper']==h['id']);record=next(r for r in read(R/'reports/helper-closure-v59/external-code-read-contracts.json')['records'] if r['source_helper']==h['id']);iat=record['guard']['iat_rva']
    # Generate only in RAM; retain every signature check and the same fallback target.
    old,identity=user.helper('InterlockedIncrement',iat,h['start']);pe=d.pefile.PE(ims[h['image_sha256']]['path'],fast_load=True);assert old==pe.get_data(h['start'],h['bytes'])
    source=inspect.getsource(user.helper);needle="'push ecx','mov ecx,eax','mov eax,[esp+4]','mov [esp+4],ecx','pop ecx'";assert source.count(needle)==1
    ns=dict(user.__dict__);exec(compile(source.replace(needle,"'xchg eax,[esp]'"),'v61-stack-relay-candidate','exec'),ns);at=h['start']+0x1000;new,_=ns['helper']('InterlockedIncrement',iat,at)
    blobs.extend([(BASE+h['start'],old),(BASE+at,new),(0x25000,d.asm('mov ecx,[esp+4];mov eax,1;lock add dword ptr [ecx],eax;ret 4',0x25000)),(identity['pointer'],bytes.fromhex(identity['implementation_bytes']))])
    for path in ['recognized','fallback']:
        target=identity['pointer'] if path=='recognized' else 0x25000;setup=f'mov dword ptr [{BASE+iat}],{target};push {DATA};'
        items.append(dict(name='DXTMSFT-shared-'+path,old=setup+f'call {BASE+h["start"]};nop',new=setup+f'call {BASE+at};nop',kind='whole_shared_body',old_body_bytes=len(old),new_body_bytes=len(new),shared_sites=55,scope='All original signature checks retained; XCHG stack relay is only a conditional candidate, including its implicit locked RMW cost'))
    items += [dict(name='SUB1-CMC-full-flags',old='mov ecx,eax;add ecx,-1;dec eax',new='sub eax,1;cmc;mov ecx,eax',kind='flag_window',scope='Full register/flag endpoint'),dict(name='STC-CMC-to-CLC',old='stc;cmc',new='clc',kind='flag_window',scope='Full endpoint'),dict(name='CLC-STC-to-STC',old='clc;stc',new='stc',kind='flag_window',scope='Full endpoint'),dict(name='LAHF-SAHF-with-EAX-restore',old='mov edx,eax;lahf;sahf;mov eax,edx',new='mov edx,eax',kind='flag_window',scope='Full endpoint; flags undefined on entry remain symbolic in formal model')]
    # Full isolated old-value-returning operation with register/flag restoration.
    # The saved entry flags are restored only to recover IF; ADD flags are kept
    # in a saved frame then merged, matching existing helper strategy.
    saved='pushfd;cli;push ecx;push edx;mov edx,[0x87000];add [0x87000],eax;pushfd;pop ecx;and ecx,0x8d5;and dword ptr [esp+8],0xfffff72a;or [esp+8],ecx;mov eax,edx;pop edx;pop ecx;popfd'
    # Identical complete operation control separates harness/timer drift.
    items.append(dict(name='saved-IF-return-old-control',old=saved,new=saved,kind='conditional_isolated_RMW',scope='Ring0, UP, no interfering NMI/DMA/alias, resident RW target and committed stack; no Windows certificate'))
    conditional='push ecx;pushfd;pop ecx;cli;push edx;mov edx,[0x87000];add [0x87000],eax;mov eax,edx;pop edx;pushfd;test ecx,0x200;jz ifoff;popfd;sti;jmp done;ifoff:popfd;done:pop ecx;ret'
    always='cli;push edx;mov edx,[0x87000];add [0x87000],eax;mov eax,edx;pop edx;sti;ret'
    blobs.extend([(0x26000,d.asm(saved+';ret',0x26000)),(0x26200,d.asm(conditional,0x26200)),(0x26400,d.asm(always,0x26400))])
    for enabled in [False,True]:
        prefix='sti;' if enabled else 'cli;';suffix=';cli'
        items.append(dict(name='conditional-IF-'+str(int(enabled)),old=prefix+'call 0x26000'+suffix,new=prefix+'call 0x26200'+suffix,kind='whole_interrupt_contract',scope='Full returned-old operation, initial IF '+str(int(enabled))+'; PIC masked, Ring0, exclusion/residency/stack contract still required'))
    items.append(dict(name='CLI-STI-IF1-only',old='sti;call 0x26000;cli',new='sti;call 0x26400;cli',kind='whole_interrupt_contract',scope='Valid normal endpoint only with initial IF=1; rejected for general IF and for Ring3 IOPL0'))
    items.append(dict(name='CLOCK_CONTROL',old='mov eax,edx;add eax,1;sub eax,1;xor eax,edx;xor eax,edx;cmp ecx,esi',new='mov eax,edx;add eax,1;sub eax,1;xor eax,edx;xor eax,edx;cmp ecx,esi',kind='control',scope='Clock calibration'))
    return items,blobs,identity

def configure():
    items,blobs,identity=forms();c.O=OUT/('PIT-u'+str(UNROLL));c.OUT=c.O/'rom';c.UNROLL=UNROLL;c.ITERATIONS=500//UNROLL
    encoded=[dict(id=n,family=item['name'],old=d.asm(item['old'],0).hex(),new=d.asm(item['new'],0).hex(),original_bytes=len(d.asm(item['old'],0)),new_bytes=len(d.asm(item['new'],0))) for n,item in enumerate(items)]
    c.pairs=lambda:encoded
    # Use assembly CALL targets at their actual locations: raw relative CALLs
    # assembled at zero cannot be pasted at arbitrary benchmark PCs.
    c.configure();b=c.b;b.CASES=[(i['name'],i['old'],i['new'],500//UNROLL) for i in items];original_transform=b.PROGRAM_TRANSFORM
    def transform(program):
        program=original_transform(program)
        for case in range(len(items)):
            for sample in range(16):
                addr=0x92000+36*(case*16+sample)+32;needle=f'pushfd;pop dword ptr [{hex(addr)}];';assert program.count(needle)==1
                program=program.replace(needle,needle+f'push eax;mov eax,[0x87000];mov [{0x96000+4*(case*16+sample)}],eax;pop eax;')
        # Zero page tables; identity map 0..32MiB, recursive PDE at 768.
        init='cld;mov edi,0x50000;xor eax,eax;mov ecx,0x5000;rep stosd;mov edi,0x51000;mov eax,7;mov ecx,8192;ptinit:stosd;add eax,4096;loop ptinit;mov edi,0x50000;mov eax,0x51007;mov ecx,8;pdinit:stosd;add eax,4096;loop pdinit;mov dword ptr [0x50c00],0x50003;'
        # One provider code page backed by ordinary RAM.
        va=identity['pointer']&~4095;pd=0x50000+(va>>22)*4;pt=0x59000+((va>>12)&1023)*4
        init+=f'mov dword ptr [{pd}],0x59007;mov dword ptr [{pt}],0x70007;mov eax,0x50000;mov cr3,eax;mov eax,cr0;or eax,0x80000000;mov cr0,eax;'
        for n,(at,body) in enumerate(blobs):init+=f'lea esi,[helperblob{n}];mov edi,{at};mov ecx,{len(body)};rep movsb;'
        init+='mov al,0xff;out 0x21,al;out 0xa1,al;'
        needle='mov [0x80008],edx;';assert program.count(needle)==1;program=program.replace(needle,needle+init)
        program=program.replace('mov dword ptr [0x82000],0;','mov dword ptr [0x82000],0;mov dword ptr [0x87000],0;')
        for n,(_,body) in enumerate(blobs):program+=f'helperblob{n}:.byte '+','.join(map(str,body))+';'
        return program
    b.PROGRAM_TRANSFORM=transform
    return items

def build():
    items=configure();c.b.build();put('PIT-u'+str(UNROLL)+'/cases.json',dict(cases=items,iterations=500//UNROLL,unroll=UNROLL,profiles=CPUS,scope='Full hot helper paths in paged private Ring0 ROM, including user helper bytes measured at Ring0; no Windows scheduler/COW/concurrency or Ring3 timing certificate'))

def snapshot(data):
    result=c.summary(data)
    for row in result['microbench']:row['target_memory']=hex(struct.unpack_from('<I',data,0x96000+4*(row['case']*16+row['block']))[0])
    return result

def run(cpu):
    configure();import boot_86box_private_v14 as private
    private.ROOT=R;source=inspect.getsource(private.main).replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(c.NT4/'emulator52/86Box.exe'))+')')
    source=source.replace('seconds//10','seconds').replace('info.hProcess,10000','info.hProcess,1000').replace('(round+1)*10','(round+1)').replace('(round+1)%3!=0','(round+1)%1!=0').replace('            assert len(candidates)==1,','            if not candidates:continue\n            assert len(candidates)==1,')
    exec(compile(source,'v61-private-PIT','exec'),private.__dict__);sys.argv=[sys.argv[0],'win2000-v61-u'+str(UNROLL)+'-'+cpu,'180']
    private.main(vm_dir=c.OUT/cpu,summary_fn=snapshot,stop_when=lambda r:r['benchmark_marker']=='0x24b0d00d',cpu_label=cpu)

def summarize():
    items=configure();rows=[]
    for profile in c.b.PROFILES:
        path=R/'reports'/('win2000-v61-u'+str(UNROLL)+'-'+profile['name'])/'result.json';result=read(path);assert result['benchmark_marker']=='0x24b0d00d' and result['completed_records']==len(items)*16
        for n,item in enumerate(items):
            records=[r for r in result['microbench'] if r['case']==n];endpoints={json.dumps([r['full_endpoint'],r['target_memory']],sort_keys=True) for r in records};equal=len(endpoints)==1
            old=[r['ticks'] for r in records if r['variant']==0];new=[r['ticks'] for r in records if r['variant']==1];factor=profile['speed']/(1193182*500)
            assert max(old+new)<60000,'Possible PIT wrap; shorten bank'
            rows.append(dict(**item,CPU=profile['name'],old_cycles_including_common_harness=statistics.median(old)*factor,new_cycles_including_common_harness=statistics.median(new)*factor,paired_cycles_saved=(statistics.median(old)-statistics.median(new))*factor,saving_interval=[(min(old)-max(new)-2)*factor,(max(old)-min(new)+2)*factor],full_endpoints_equal=equal,records=records,raw_result=str(path),raw_result_sha256=sha(path.read_bytes()),integration_certificate=None))
    put('PIT-u'+str(UNROLL)+'/results.json',dict(rows=rows,all_full_endpoints_equal=all(r['full_endpoints_equal'] for r in rows),measurement='86Box interpreter PIT at 1193182 Hz; Ring0 ROM, not hardware, Ring3 timing or Windows throughput',iterations=500//UNROLL,unroll=UNROLL,samples=16))
    print('PIT',len(rows),'full-window CPU comparisons; endpoint equality',all(r['full_endpoints_equal'] for r in rows),flush=True)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('action',choices=['build','run','summarize']);ap.add_argument('--cpu');ap.add_argument('--unroll',type=int,choices=[1,2],default=1);args=ap.parse_args();UNROLL=args.unroll
    if args.action=='build':build()
    elif args.action=='run':run(args.cpu)
    else:summarize()
