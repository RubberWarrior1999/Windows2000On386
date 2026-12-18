"""Separate address-size inventory; no linear decode is production authority."""
import collections,gzip,json
import direct_386_backend as d
O=d.R/'reports/address-prefix-v49'
def classify(p):
    words=p['asm'].split();op=next((x for x in words if x not in ['rep','repe','repne','repz','repnz','lock','bnd']),words[0])
    if op=='lea':return 'LEA_RESULT_%d'%p['operand_widths'][0]
    if op.startswith('loop') or op in ['jcxz','jecxz']:return 'IMPLICIT_COUNTER_BRANCH'
    if op.startswith('xlat'):return 'IMPLICIT_XLAT'
    if op in ['movsb','movsw','movsd','cmpsb','cmpsw','cmpsd','scasb','scasw','scasd','stosb','stosw','stosd','lodsb','lodsw','lodsd','insb','insw','insd','outsb','outsw','outsd']:
        return 'IMPLICIT_STRING_IO' if op.startswith(('ins','outs')) else 'IMPLICIT_STRING'
    if p['memory_accesses']:return 'EXPLICIT_MEMORY'
    return 'NO_EXPLICIT_ADDRESS_OPERAND_REQUIRES_OPCODE_REVIEW'
def main():
    old=json.loads((d.R/'reports/operand-prefix-v48/inventory.json').read_text())
    extra=json.loads((O/'legacy-inventory.json').read_text());rows=[r for r in old['modules'] if r['format'] in ['PE32','NE']]
    rows += [r for r in extra['modules'] if r.get('report')]
    seen=set();counts=collections.Counter();formats=collections.Counter();modules=[];total=0
    with gzip.open(O/'address-sites.json.gz','wt',encoding='utf-8') as output:
        output.write('[');first=True
        for r in rows:
            if r['sha256'] in seen:continue
            seen.add(r['sha256']);path=r['report']
            if str(path).endswith('.gz'):
                with gzip.open(path,'rt') as f:report=json.load(f)
            else:report=json.loads(__import__('pathlib').Path(path).read_text())
            local=collections.Counter()
            for p in report['prefixes']:
                if not p['address_size_prefix']:continue
                kind=classify(p);local[kind]+=1;counts[kind]+=1;total+=1
                item=dict(module=r['module'],sha256=r['sha256'],source=r['source'],format=r['format'],classification=kind,**p)
                item['data_memory_access']=kind not in ['LEA_RESULT_16','LEA_RESULT_32','NO_EXPLICIT_ADDRESS_OPERAND_REQUIRES_OPCODE_REVIEW','IMPLICIT_COUNTER_BRANCH']
                item['LOCK_retained_required']='lock ' in p['asm']
                item['runtime_mode_proved']=False
                item['default_segment_rules']='16-bit BP implies SS; 32-bit base EBP/ESP implies SS; SIB index alone does not select SS; explicit override must be retained.'
                item['admitted']=False
                if not first:output.write(',')
                output.write(json.dumps(item));first=False
            formats[r['format']]+=1
            modules.append(dict(module=r['module'],sha256=r['sha256'],format=r['format'],counts=dict(local),report=str(path)))
        output.write(']')
    wanted=['win32k.sys','gdi32.dll','vga.dll','vga.drv','dibeng','dibeng.dll','ntdll.dll']
    summary=dict(status='ADDRESS_PREFIX_DISCOVERY_NOT_CODE_APPROVAL',unique_images=len(seen),formats=dict(formats),
        address67_sightings=total,classes=dict(counts),modules=modules,
        priority_presence={name:sum(r['module'].lower()==name for r in rows) for name in wanted},
        implicit_requirements=['Full ESI/EDI and count registers','DF, direction and 16-bit wrap','REP restart state and fault boundary','LOOP/JCXZ full-register differences','Real/protected/V86 segment and stack attributes'],
        explicit_memory_requirements=['Equal offset with no truncation mismatch','Same segment selector, base, limit and access rights','Same access width/order/LOCK and linear address','Same page faults, COW and no-386-WP behavior','Same instruction length and all original entry addresses'],
        real_mode_and_V86_authority='DOS inventory describes initial file layout only; no runtime mode or reachable code authority is inferred.',
        ISO_changes=0,prefixes_eliminated=0,bytes_recovered=0)
    (O/'inventory.json').write_text(json.dumps(summary,indent=2)+'\n')
    print('ADDRESS INVENTORY',len(seen),total,dict(counts),flush=True)
if __name__=='__main__':main()
