"""Native XCHG in five existing driver backends, retaining exact identities.

Helpers fit in their old reserved ranges, so image sizes/relocations and loader
entry selectors stay fixed. Both kernels gain an additional exact checksum
alternative, retaining the original and prior patched variants as well.
"""
import json,copy,struct
from pathlib import Path
import direct_386_backend as d
from build_kernel_exchange_v34 import helper
R=d.R;O=R/'installer-v34';BASE=R/'installer-v32'

def checksum(raw):
    out=bytearray(raw);p=d.pefile.PE(data=bytes(out));at=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');struct.pack_into('<I',out,at,p.generate_checksum());q=d.pefile.PE(data=bytes(out));assert q.verify_checksum();return bytes(out),q,at

def main():
    if (O/'direct-drivers.json').exists():
        prior=json.loads((O/'direct-drivers.json').read_text())
        for row in prior['modules']:
            if 'v34_native_exchange' in row:assert d.sha(Path(row['path']).read_bytes())==row['sha256']
    (O/'drivers').mkdir(exist_ok=True);report=json.loads((BASE/'direct-drivers.json').read_text());report['iteration']=34;changed=[];sites=0
    for row in report['modules']:
        eligible=[x for x in row.get('selected',[]) if [a['op'] for a in x.get('ir',[])]==['cmpxchg','jne'] and x['ir'][1]['args'][0]['value']==x['rva']]
        if not eligible:continue
        old=Path(row['path']).read_bytes();assert d.sha(old)==row['sha256'];p=d.pefile.PE(data=old);out=bytearray(old);ranges=[]
        for plan in eligible:
            original=bytes.fromhex(plan['thunk_bytes']);code=helper(plan,plan['thunk_rva']);assert len(code)<=len(original)
            code+=b'\x90'*(len(original)-len(code));off=p.get_offset_from_rva(plan['thunk_rva']);assert old[off:off+len(original)]==original
            out[off:off+len(code)]=code;ranges.append((off,off+len(code)));plan.update(thunk_bytes=code.hex(),native_unconditional_exchange=True);sites+=1
        raw,q,co=checksum(out);ranges.append((co,co+4));assert len(raw)==len(old) and q.OPTIONAL_HEADER.SizeOfImage==p.OPTIONAL_HEADER.SizeOfImage
        assert all(any(lo<=i<hi for lo,hi in ranges) for i,(a,b) in enumerate(zip(old,raw)) if a!=b)
        old_meta=copy.deepcopy(row);target=O/'drivers'/Path(row['path']).name;target.write_bytes(raw)
        row.update(path=str(target),sha256=d.sha(raw),checksum=q.OPTIONAL_HEADER.CheckSum)
        row['v34_native_exchange']=dict(parent_sha256=old_meta['sha256'],parent_checksum=old_meta['checksum'],native_sites=[x['rva'] for x in eligible],allowed_delta_file_ranges=ranges,
            size_relocations_original_instruction_rvas_and_entry_initializer_unchanged=True)
        changed.append(dict(module=row['module'],old_checksum=old_meta['checksum'],checksum=row['checksum'],image_size=row['image_size'],sha256=row['sha256'],source_sha256=row['original_sha256']))
        print(row['module'],len(eligible),'native loops',row['sha256'],flush=True)
    assert sites==43 and len(changed)==5
    (O/'direct-drivers.json').write_text(json.dumps(report,indent=2)+'\n')
    for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
        current=O/name if name=='ntoskrnl.exe' else BASE/name;prior_path=current.with_name(name+'.manifest.json')
        old=current.read_bytes();m=json.loads(prior_path.read_text());assert d.sha(old)==m['output_sha256'];p=d.pefile.PE(data=old)
        # These are exact original loader-identity instructions, before helpers.
        parent=json.loads((BASE/(name+'.manifest.json')).read_text());start=m['shim_rva']+m['shim_size'];at=d.align(start,16);tail=bytearray(b'\x90'*(at-start));out=bytearray(old);patches=[]
        for row in changed:
            prefix=b'\x81\x7f\x40'+struct.pack('<I',row['old_checksum']);old_shim=p.get_data(parent['shim_rva'],parent['shim_size'])
            matches=[];cursor=0
            while True:
                pos=old_shim.find(prefix,cursor)
                if pos<0:break
                matches.append(parent['shim_rva']+pos);cursor=pos+1
            assert len(matches)==1,(name,row['module'],matches)
            site=matches[0];ins=list(d.MD.disasm(p.get_data(site,20),site))[:2];assert ins[0].bytes==prefix and ins[1].mnemonic=='jne'
            n=sum(i.size for i in ins);assert n>=5;good=site+n;bad=ins[1].operands[0].imm
            code=d.asm(f'cmp dword ptr [edi+0x40],{row["old_checksum"]}; je {good}; cmp dword ptr [edi+0x40],{row["checksum"]}; je {good}; jmp {bad}',at)
            off=p.get_offset_from_rva(site);old_bytes=old[off:off+n];patch=d.jump(site,at,n);out[off:off+n]=patch
            patches.append(dict(module=row['module'],rva=site,file_offset=off,size=n,before=old_bytes.hex(),after=patch.hex(),thunk_rva=at,thunk_bytes=code.hex(),
                retained_checksum=row['old_checksum'],additional_checksum=row['checksum'],required_image_size_unchanged=row['image_size']))
            tail.extend(code);at+=len(code);padding=(-at)%16;tail.extend(b'\x90'*padding);at+=padding
            for item in m['items']:
                if item.get('domain')=='driver' and item['module_name']==row['module'] and item['module']['sha256']==row['source_sha256']:
                    item['module'].setdefault('compatible_images',[]).append(dict(checksum=row['checksum'],image_size=row['image_size'],sha256=row['sha256']))
        assert at<m['stats_rva'];off=p.get_offset_from_rva(start);assert not any(old[off:off+len(tail)]);out[off:off+len(tail)]=tail
        raw,q,co=checksum(out);allowed=[(off,off+len(tail)),(co,co+4)]+[(x['file_offset'],x['file_offset']+x['size']) for x in patches]
        assert len(raw)==len(old) and all(any(lo<=i<hi for lo,hi in allowed) for i,(a,b) in enumerate(zip(old,raw)) if a!=b)
        m.update(shim_size=at-m['shim_rva'],output_sha256=d.sha(raw))
        m['v34_driver_identities']=dict(parent_sha256=d.sha(old),additional_variants=changed,patches=patches,allowed_delta_file_ranges=allowed,
            old_variants_still_accepted=True,module_names_sizes_opcode_guards_and_emulation_handler_bodies_unchanged=True)
        if 'v34_native_exchange' in m:m['v34_native_exchange']['allowed_delta_file_ranges']+=allowed
        (O/name).write_bytes(raw);(O/(name+'.manifest.json')).write_text(json.dumps(m,indent=2)+'\n');(O/(name+'.shim.bin')).write_bytes(q.get_data(m['shim_rva'],m['shim_size']))
        print(name,'five extra exact driver identities',m['output_sha256'],flush=True)
    path=O/'interlocked.json';m=json.loads(path.read_text());m.update(driver_native_exchange_sites=sites,driver_native_exchange_modules=5,
        kernel_sha256=d.sha((O/'ntoskrnl.exe').read_bytes()),mp_kernel_sha256=d.sha((O/'ntkrnlmp.exe').read_bytes()));path.write_text(json.dumps(m,indent=2)+'\n')
if __name__=='__main__':main()
