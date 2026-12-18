"""Local five-model PIT Pareto measurements; true USE16 and USE32 code segments."""
import inspect,json,statistics,struct,sys
import performance_v57 as p
import constant_costs_v56 as c
import portable_permutations_v57 as perm
from portable_permutation_tests_v57 import FAMILIES

def configure(mode):
    out=p.O/('permutation-costs-USE'+str(mode));blobs=[]
    def pairs():
        rows=[]
        for family in ['accumulator-cycle','nonaccumulator-cycle']:
            candidates=perm.generate(FAMILIES[family],mode,mode,'esi')['candidates']
            original=min((x for x in candidates if x['MOV'] and not x['XCHG']),key=lambda x:x['bytes'])
            pure=[x for x in candidates if x['XCHG'] and not x['MOV']]
            compact=min(pure,key=lambda x:(x['bytes'],x['instructions']))
            same_count=[x for x in pure if x['instructions']==compact['instructions']]
            long=max(same_count,key=lambda x:x['bytes'])
            hybrid=min((x for x in candidates if x['MOV'] and x['XCHG']),key=lambda x:(x['bytes'],x['instructions']))
            for kind,candidate in [('compact-XCHG',compact),('long-XCHG',long),('hybrid',hybrid)]:
                old,new=original['hex'],candidate['hex'];index=len(rows)
                if mode==16:
                    bodies=[]
                    for raw in [old,new]:
                        offset=sum(len(b) for b in blobs);blobs.append(bytes.fromhex(raw)+bytes.fromhex('66cb'))
                        bodies.append((b'\x9a'+struct.pack('<I',offset)+b'\x18\x00').hex())
                    old,new=bodies
                rows.append(dict(id=index,family=family,kind=kind,old=old,new=new,original_hex=original['hex'],candidate_hex=candidate['hex'],
                    original_bytes=original['bytes'],new_bytes=candidate['bytes'],liveout_masks=candidate['liveout_masks'],mode=mode,
                    common_far_CALL_RETF=mode==16,production_promoted=False))
        control=p.asm('mov eax,edx;add eax,1;sub eax,1;xor eax,edx;xor eax,edx;cmp ecx,esi').hex()
        rows.append(dict(id=len(rows),family='CLOCK_CONTROL',kind='control',old=control,new=control,original_bytes=len(bytes.fromhex(control)),new_bytes=len(bytes.fromhex(control)),liveout_masks={r:0xffffffff for r in perm.g.GPRS}))
        return rows
    # pairs() is called repeatedly by the generic harness; reset the blob map
    # each time so each far pointer and ROM data section has the same layout.
    def stable_pairs():blobs.clear();return pairs()
    c.O=p.O;c.OUT=out;c.pairs=stable_pairs;c.UNROLL=4;c.ITERATIONS=1000
    rows=c.configure();original_transform=c.b.PROGRAM_TRANSFORM
    def transform(program):
        program=original_transform(program)
        if mode==16:
            data=b''.join(blobs);copy=f'mov esi,permutation16_data;mov edi,0x30000;mov ecx,{len(data)};rep movsb;'
            marker='mov [0x80008],edx;';assert program.count(marker)==1;program=program.replace(marker,marker+copy)
            program+='permutation16_data:.byte '+','.join(str(n) for n in data)+';'
        return program
    c.b.PROGRAM_TRANSFORM=transform
    for name in ['run']:
        source=inspect.getsource(getattr(c,name))
        # The imported function remains the v56 implementation in each process.
        source=source.replace('win2000-constant-v56-costs-',f'win2000-v57-permutation-USE{mode}-')
        source=source.replace('configure();import boot_86box_private_v14 as private','import boot_86box_private_v14 as private')
        exec(compile(source,'v57-permutation-'+name,'exec'),c.__dict__)
    return rows,out

def build(mode):
    rows,out=configure(mode);c.b.build()
    if mode==16:
        # Add a D=0 executable segment with base30000h. SS remains USE32.
        # Both alternatives pay the same far CALL32 / operand-size RETF32.
        for profile in c.b.PROFILES:
            folder=out/profile['name']/'roms/machines'/profile['machine'];path=next(folder.iterdir());raw=bytearray(path.read_bytes()[:65536])
            before=bytes.fromhex('b918e0');assert raw[:0x300].count(before)==1
            at=raw.index(before,0,0x300);raw[at:at+3]=bytes.fromhex('b920e0');struct.pack_into('<H',raw,0x800,31)
            raw[0xf018:0xf020]=bytes.fromhex('ffff0000039a0000')
            path.write_bytes(raw if profile['machine']=='asus386' else raw+raw)
        meta=p.read(out/'manifest.json');meta.update(USE16_code_segment=dict(selector=24,base=0x30000,D=0,limit=65535),
            common_fixture='CALL ptr16:32 from USE32 to USE16;66 RETF restores USE32; both forms pay identical fixture')
        p.dump(out/'manifest.json',meta)
    p.dump(out/'pairs.json',dict(pairs=rows,mode=mode,scope='Local model costs, not inherited by portable methods; ESI is a proven dead temporary'))

def summarize(mode):
    forms,out=configure(mode);rows=[];signatures={'am386-dx40':0x308,'intel-dx2-66':0x433,'intel-dx4-100':0x483,'amd-am5x86-133':0x4e0,'amd-am5x86-160':0x4e0}
    for profile in c.b.PROFILES:
        path=p.R/'reports'/f'win2000-v57-permutation-USE{mode}-{profile["name"]}'/'result.json';result=p.read(path)
        assert result['benchmark_marker']=='0x24b0d00d' and result['completed_records']==16*len(forms)
        assert int(result['reset_EDX_signature'],16)==signatures[profile['name']]
        for index,form in enumerate(forms):
            records=[r for r in result['microbench'] if r['case']==index];assert len(records)==16
            masks=dict(form['liveout_masks'],EFLAGS=0xffffffff)
            endpoints=[{r:int(record['full_endpoint'][r],16)&mask for r,mask in masks.items()} for record in records]
            assert all(e==endpoints[0] for e in endpoints), (mode,profile['name'],form['family'],form['kind'],'live endpoint mismatch')
            old=statistics.median(r['ticks'] for r in records if r['variant']==0);new=statistics.median(r['ticks'] for r in records if r['variant']==1)
            factor=profile['speed']/(1193182*c.ITERATIONS*c.UNROLL)
            rows.append(dict(form,cpu=profile['name'],old_PIT_ticks=old,new_PIT_ticks=new,old_block_cycles=old*factor,new_block_cycles=new*factor,
                cycles_saved=(old-new)*factor,two_tick_resolution=2*factor,live_endpoint=endpoints[0],raw_result=str(path),raw_result_sha256=p.sha(path)))
    fronts=[]
    for cpu in signatures:
        for family in FAMILIES:
            measured=[r for r in rows if r['cpu']==cpu and r['family']==family]
            if not measured:continue
            base=measured[0];points=[dict(kind='MOV-temporary',bytes=base['original_bytes'],cycles=base['old_block_cycles'],hex=base['original_hex'])]
            points += [dict(kind=r['kind'],bytes=r['new_bytes'],cycles=base['old_block_cycles']-r['cycles_saved'],hex=r['candidate_hex']) for r in measured]
            unique={}
            for point in points:unique.setdefault(point['hex'],point)
            points=list(unique.values())
            fronts.append(dict(cpu=cpu,mode=mode,family=family,front=perm.pareto(points,tolerance=base['two_tick_resolution']),points=points,
                fixture_included=True,production_promoted=False))
    controls={r['cpu']:r['old_PIT_ticks'] for r in rows if r['family']=='CLOCK_CONTROL'};ratio=controls['amd-am5x86-133']/controls['amd-am5x86-160']
    assert abs(ratio/(160000000/133333333)-1)<0.03
    p.dump(out/'results.json',dict(status='PASS',mode=mode,results=rows,Pareto=fronts,profile160_calibrated=True,
        measurement_kind='86Box5.2 interpreter PIT; actual USE16/USE32 descriptor; not physical hardware or Windows throughput',
        elapsed_includes_common_driver_and_far_call_fixture=mode==16,global_optimality_claimed=False,CPU_costs_transferred=False))
    print('PERMUTATION PIT PASS USE',mode,len(rows),'pairs',len(fronts),'fronts',flush=True)
if __name__=='__main__':
    action=sys.argv[1];mode=int(sys.argv[2])
    if action=='build':build(mode)
    elif action=='summarize':summarize(mode)
    else:configure(mode);c.run(action)
