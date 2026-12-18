"""Frozen v43 media: operand/address prefixes, PE32 and legacy NE segments.

Linear decoding is inventory only. Rewrites require independent rooted entry,
data-flow, exception and timing admission; this script never changes media.
"""
import collections
import gzip
import io
import json
import struct
import subprocess
import sys
from pathlib import Path
import direct_386_backend as d
import build_direct_iso_v31 as media
import capstone.x86_const as xc
from capstone import CS_MODE_16
O=d.R/'reports/operand-prefix-v48'
PREFIXES={0xf0,0xf2,0xf3,0x2e,0x36,0x3e,0x26,0x64,0x65,0x66,0x67}
PRIORITY=('win32k.sys','gdi32.dll','user32.dll','vga.dll','videoprt.sys','vga.sys','ntdll.dll','kernel32.dll','msvcrt.dll','ntoskrnl.exe','ntkrnlmp.exe')


def write(path,value):path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf-8')


def rows():
    index=json.loads((d.R/'reports/strength-v42/exhaustive/current-media.json').read_text())
    active=json.loads((d.R/'reports/iteration43-iso.json').read_text())
    assert media.sha(active['iso'])==active['sha256']
    overrides={x['source_sha256']:x for x in active['payloads']}
    result=[]
    for row in index['modules']:
        row=dict(row)
        if row['sha256'] in overrides:
            alt=overrides[row['sha256']];row.update(path=alt['path'],sha256=alt['sha256'])
        if not Path(row['path']).is_file():
            # Preserve historical inventory; recover into this research folder.
            loc=row['locations'][0];assert loc['member'] is None
            folder=O/'recovered'/row['sha256'];folder.mkdir(parents=True,exist_ok=True)
            cd=media.pycdlib.PyCdlib();cd.open(active['iso']);buf=io.BytesIO();cd.get_file_from_iso_fp(buf,iso_path=loc['container'][0]);cd.close()
            src=folder/Path(loc['container'][0]).name;src.write_bytes(buf.getvalue());dest=folder/row['module']
            if src.name.endswith('_'):
                q=subprocess.run(['C:/Windows/System32/expand.exe',str(src),str(dest)],capture_output=True,creationflags=0x08000000);assert q.returncode==0
            else:dest.write_bytes(src.read_bytes())
            assert d.sha(dest.read_bytes())==row['sha256'];row['path']=str(dest)
        result.append(row)
    result.sort(key=lambda x:(PRIORITY.index(x['module']) if x['module'] in PRIORITY else 100,x['module'],x['sha256']))
    containers={path:c for c in index['containers'] for path in c['iso_paths']}
    legacy=[]
    for row in index['excluded_non_PE32']:
        c=containers[row['container'][0]];folder=Path(c['folder'])
        if c['cabinet'] or c['compressed']:path=folder/'expanded'/row['member']
        else:path=Path(c['input'])
        if path.is_file():legacy.append(dict(path=str(path),module=row['member'],locations=row['container'],legacy=True))
        else:legacy.append(dict(missing=True,module=row['member'],locations=row['container'],path=str(path)))
    write(O/'sources.json',dict(iso=active['iso'],iso_sha256=active['sha256'],PE_modules=result,legacy=legacy,
                              current_v43_overrides=len(overrides),historical_missing_file_recovered=True))
    return result,legacy


def parts(raw,legacy):
    if not legacy:
        p=d.pefile.PE(data=raw,fast_load=True)
        return [dict(name=s.Name.rstrip(b'\0').decode(errors='replace'),address=s.VirtualAddress,default_bits=32,
                     raw=s.get_data(),file_offset=s.PointerToRawData) for s in p.sections if s.Characteristics&0x20000000], 'PE32'
    if len(raw)<64 or raw[:2]!=b'MZ':return [],'NON_MZ'
    ne=struct.unpack_from('<I',raw,0x3c)[0]
    if raw[ne:ne+2]!=b'NE':return [],raw[ne:ne+2].decode('ascii',errors='replace') or 'DOS'
    count=struct.unpack_from('<H',raw,ne+0x1c)[0];table=ne+struct.unpack_from('<H',raw,ne+0x22)[0];shift=struct.unpack_from('<H',raw,ne+0x32)[0];answer=[]
    for n in range(count):
        off,size,flags,minsize=struct.unpack_from('<4H',raw,table+n*8)
        if not off or flags&1:continue
        at=off<<shift;size=size or 65536;assert at+size<=len(raw)
        answer.append(dict(name='segment-%d'%(n+1),address=0,default_bits=32 if flags&0x2000 else 16,
                           raw=raw[at:at+size],file_offset=at,segment_flags=flags))
    return answer,'NE'


def scan(row):
    raw=Path(row['path']).read_bytes();digest=d.sha(raw)
    if not row.get('legacy'):assert digest==row['sha256']
    sections,kind=parts(raw,row.get('legacy',False));records=[];proposals=[];totals=collections.Counter()
    for sec in sections:
        md=d.Cs(d.CS_ARCH_X86,d.CS_MODE_32 if sec['default_bits']==32 else CS_MODE_16);md.skipdata=True
        detailed=d.Cs(d.CS_ARCH_X86,d.CS_MODE_32 if sec['default_bits']==32 else CS_MODE_16);detailed.detail=True
        previous=[]
        for at,n,op,args in md.disasm_lite(sec['raw'],sec['address']):
            offset=at-sec['address'];body=sec['raw'][offset:offset+n];prefix=[]
            for b in body:
                if b not in PREFIXES:break
                prefix.append(b)
            if op=='.byte':previous=[];continue
            totals['decoded_instructions']+=1
            if 0x66 in prefix or 0x67 in prefix:
                i=next(detailed.disasm(body,at));widths=[o.size*8 for o in i.operands]
                mandatory=0x66 in prefix and any(getattr(xc,name,-1) in i.groups for name in ('X86_GRP_SSE2','X86_GRP_SSE3','X86_GRP_SSSE3','X86_GRP_SSE41','X86_GRP_SSE42','X86_GRP_AVX','X86_GRP_AVX2'))
                effective=16 if sec['default_bits']==32 else 32
                regs_read,regs_write=i.regs_access()
                memory=[dict(bits=o.size*8,segment=i.reg_name(o.mem.segment) if o.mem.segment else 'default DS/SS',
                             base=i.reg_name(o.mem.base) if o.mem.base else None,index=i.reg_name(o.mem.index) if o.mem.index else None,
                             scale=o.mem.scale,disp=o.mem.disp,access=o.access) for o in i.operands if o.type==d.X86_OP_MEM]
                category=('MOV' if op.startswith('mov') else 'LOGIC' if op in ('and','or','xor','not') else 'ARITHMETIC' if op in ('add','sub','inc','dec','adc','sbb','neg') else 'SHIFT_ROTATE' if op in ('shl','shr','sar','rol','ror','rcl','rcr','shld','shrd') else 'FLAGS_COMPARE' if op in ('cmp','test') else 'ADDRESS' if op=='lea' else 'OTHER')
                record=dict(segment=sec['name'],rva=at,file_offset=sec['file_offset']+offset,bytes=body.hex(),asm=op+' '+args,
                            default_operand_bits=sec['default_bits'],
                            operand_size_attribute_bits=effective if 0x66 in prefix and not mandatory else sec['default_bits'],
                            effective_operand_bits=widths[0] if widths else 'implicit/ignored: instruction-specific model required',
                            operand_size_prefix=0x66 in prefix,address_size_prefix=0x67 in prefix,
                            effective_address_bits=(16 if sec['default_bits']==32 else 32) if 0x67 in prefix else sec['default_bits'],
                            mandatory_opcode_prefix=mandatory,category=category,operand_widths=widths,
                            registers_read=[i.reg_name(r) for r in regs_read],registers_written=[i.reg_name(r) for r in regs_write],
                            memory_accesses=memory,decode_authority='LINEAR_INVENTORY_ONLY',
                            upper_bit_state='Not established; candidate preconditions require rooted all-entry dataflow',
                            previous_instructions=previous[-3:])
                records.append(record);totals[category]+=1
                totals['operand_66']+=int(0x66 in prefix);totals['address_67']+=int(0x67 in prefix);totals['mandatory_66']+=int(mandatory)
                if 0x66 in prefix and not mandatory and op=='mov' and sec['default_bits']==32 and len(i.operands)==2:
                    dst,src=i.operands
                    if dst.type==d.X86_OP_REG and dst.size==2 and src.size==2 and src.type in (d.X86_OP_REG,d.X86_OP_MEM):
                        word=i.reg_name(dst.reg);family=dict(ax='eax',bx='ebx',cx='ecx',dx='edx',si='esi',di='edi',bp='ebp',sp='esp').get(word)
                        if family and family!='esp':
                            proposals.append(dict(segment=sec['name'],rva=at,bytes=body.hex(),asm=op+' '+args,destination=family,
                                                  source_kind='memory16' if memory else 'register16',
                                                  alternatives=['MOVZX with justified zero upper half','MOVSX with justified matching sign upper half'],
                                                  prior=previous[-5:],status='DISCOVERY_ONLY_NOT_ADMITTED'))
            previous.append(dict(rva=at,size=n,bytes=body.hex(),asm=op+' '+args));previous=previous[-5:]
            if op.startswith(('j','call','ret','loop','int')):previous=[]
    return dict(schema_version=2,module=row['module'],sha256=digest,source=row['path'],format=kind,counts=dict(totals),prefixes=records,
                MOV_candidates=proposals,legacy=bool(row.get('legacy')),applied=0,
                unsupported_reason=None if kind in ['PE32','NE'] else 'DOS/LE/LX or other format requires its own segment and loader model')


def main():
    O.mkdir(exist_ok=True);(O/'images').mkdir(exist_ok=True)
    pe,legacy=rows();allrows=pe+legacy;limit=int(sys.argv[1]) if len(sys.argv)>1 else len(allrows)
    summaries=[];counts=collections.Counter();missing=[]
    for index,row in enumerate(allrows[:limit]):
        if row.get('missing'):missing.append(row);continue
        digest=row.get('sha256') or media.sha(row['path']);path=O/'images'/(digest+'-v2.json.gz')
        if path.exists():
            with gzip.open(path,'rt',encoding='utf-8') as f:r=json.load(f)
        else:
            r=scan(row)
            with gzip.open(path,'wt',encoding='utf-8') as f:json.dump(r,f,separators=(',',':'))
        counts.update(r['counts']);summaries.append(dict(module=r['module'],sha256=r['sha256'],source=r['source'],report=str(path),format=r['format'],counts=r['counts'],MOV_candidates=len(r['MOV_candidates'])))
        if index<20 or index%50==0:print('AUDIT',index+1,'/',len(allrows),row['module'],r['counts'].get('operand_66',0),'66;',len(r['MOV_candidates']),'MOV',flush=True)
        if index%25==0:write(O/'progress.json',dict(scanned=len(summaries),available=len(allrows),counts=dict(counts)))
    write(O/'inventory.json',dict(status='COMPLETE_DISCOVERY_NOT_INTEGRATION' if limit>=len(allrows) else 'PARTIAL_DISCOVERY_NOT_INTEGRATION',
          scanned=len(summaries),available=len(allrows),counts=dict(counts),modules=summaries,missing=missing,
          MOV_candidates=sum(x['MOV_candidates'] for x in summaries),binary_changes=0,
          caveat='Linear instruction decoding includes possible embedded data. No candidate is approved without code-root, all-entry data-flow, exact exception and per-CPU timing checks. NE default sizes are taken per code segment; 66 is distinct from 67 and SIMD mandatory opcode prefixes.'))
    print('INVENTORY',len(summaries),'images',dict(counts),flush=True)


if __name__=='__main__':main()
