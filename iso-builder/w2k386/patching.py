"""Exact component recipes, normal setup options and complete CAB readback."""
from pathlib import Path
import gzip,json,re,struct
from . import cabinet,fdi,recipe
from .util import sha,digest,within,write_json
class Rules:
    @staticmethod
    def key(location):
        path,sep,member=location.partition('|')
        return '/'+('/'.join(p.split(';',1)[0] for p in path.strip('/').split('/'))).upper()+(sep+member.casefold() if sep else '')
    def __init__(self,app,profile):
        self.app=Path(app);self.rows={self.key(r['location']):r for r in profile['components']};self.cache={};self.seen=set();self.changes=[]
        if len(self.rows)!=len(profile['components']):raise ValueError('Duplicate patch location')
    def apply(self,location,data):
        location=self.key(location)
        row=self.rows.get(location)
        if row is None:return data
        self.seen.add(location);before=sha(data)
        if before==row['target_sha256']:return data
        origin=next((x for x in row['inputs'] if x['sha256']==before),None)
        if origin is None:raise ValueError('Unsupported component '+location+' SHA256 '+before)
        path=within(self.app,origin['recipe'])
        if digest(path)!=origin['recipe_sha256']:raise ValueError('Patch recipe integrity mismatch')
        if path not in self.cache:
            r=json.loads(gzip.decompress(path.read_bytes()))
            if r['input_sha256']!=before or r['output_sha256']!=row['target_sha256']:raise ValueError('Recipe/profile mismatch')
            self.cache[path]=r
        new=recipe.apply(data,self.cache[path]);self.changes.append(dict(location=location,before_sha256=before,after_sha256=sha(new),before_bytes=len(data),after_bytes=len(new)))
        return new
    def finish(self):
        missing=set(self.rows)-self.seen
        if missing:raise ValueError('Required media locations missing: '+', '.join(sorted(missing)))
def normalize_setup(data,setup_boot=False):
    if data.startswith(b'\xff\xfe'):enc='utf-16le';bom=b'\xff\xfe';text=data[2:].decode(enc)
    elif data.startswith(b'\xef\xbb\xbf'):enc='utf8';bom=b'\xef\xbb\xbf';text=data[3:].decode(enc)
    else:enc='cp1252';bom=b'';text=data.decode(enc)
    lines=[];section='';changes=[]
    for line in text.splitlines(keepends=True):
        m=re.match(r'\s*\[([^\]]+)\]',line)
        if m:section=m.group(1).casefold()
        item=re.match(r'^(\s*)([^;=\r\n]+)\s*=(.*?)(\r?\n)?$',line)
        if item:
            key=item.group(2).strip().casefold()
            installed_options=(key in ('osloadoptions','osloadoptionsvar','bootoptions') and not (setup_boot and section=='setupdata'))
            if installed_options or section=='operating systems':
                prefix='';options=line
                if section=='operating systems':
                    label=re.match(r'^(\s*[^=]+\s*=\s*"[^"]*")(.*)$',line.rstrip('\r\n'))
                    if label:prefix=label.group(1);options=line[len(prefix):]
                new=prefix+re.sub(r'(?i)/(?:noguiboot|basevideo)(?:=[^\s"]*)?\b','',options)
                if new!=line:
                    line=new;changes.append(dict(section=section,key=key,change='Removed diagnostic boot switches'))
            if section=='display' and key in ('bitsperpel','bitsperpixel') and item.group(3).strip().strip('"')=='4':
                changes.append(dict(section=section,key=key,change='Removed forced 4bpp desktop depth'))
                line='; Windows2000On386 uses automatic normal display selection'+(item.group(4) or '')
        lines.append(line)
    result=bom+''.join(lines).encode(enc)
    return result,changes

def unpack_single(source,work,name):
    meta=cabinet.parse(source)
    if len(meta['entries'])!=1 or len(meta['folders'])!=1 or meta['entries'][0]['offset']!=0 or meta['flags']&3:raise ValueError('Expected an independent single-file cabinet')
    actual=meta['entries'][0]['name'].casefold()
    if actual!=name.casefold() and not re.fullmatch(r'[0-9a-f]{16}-'+re.escape(name.casefold()),actual):raise ValueError('Compressed component member name mismatch')
    report=fdi.extract(source,work,[meta['entries'][0]['name']],mode='memory');data=report.pop('_data')
    if not report['Microsoft_FDICopy_success'] or report['callback_errors'] or len(data)!=1:raise ValueError('Single component FDI extraction failed')
    write_json(Path(work)/'FDI.json',report)
    return next(iter(data.values())),meta

def pack_single(meta,data,target,verification,name=None):
    streams={(meta['name'],0):[cabinet.data_block(p,n) for p,n in cabinet.compress(data)]}
    changes={(meta['name'],meta['entries'][0]['field']):(len(data),0)}
    target=Path(target);rebuilt=cabinet.rebuild(meta,streams,changes)
    member=meta['entries'][0]['name']
    if name and member.casefold()!=name.casefold():
        # v43 cached some members as <source-hash16>-name.dll. Restore the
        # canonical Setup filename while preserving data/date/attributes.
        if not re.fullmatch(r'[0-9a-fA-F]{16}-'+re.escape(name),member,re.IGNORECASE):raise ValueError('Unrecognized cached member alias')
        start=meta['entries'][0]['field']+16;end=rebuilt.index(0,start)
        renamed=bytearray(rebuilt[:start]+name.encode('ascii')+rebuilt[end:]);delta=len(renamed)-len(rebuilt)
        field=meta['folders'][0]['field'];offset=struct.unpack_from('<I',renamed,field)[0]
        struct.pack_into('<I',renamed,field,offset+delta);struct.pack_into('<I',renamed,8,len(renamed));rebuilt=bytes(renamed);member=name
    target.write_bytes(rebuilt)
    after=cabinet.parse(target)
    for field in ('name','date','time','attributes','folder'):
        expected=member if field=='name' else meta['entries'][0][field]
        if after['entries'][0][field]!=expected:raise ValueError('Single component CAB metadata mismatch')
    report=fdi.extract(target,verification,[member],mode='hash')
    write_json(Path(verification)/'FDI.json',report)
    if not report['Microsoft_FDICopy_success'] or report['callback_errors'] or len(report['extracted'])!=1 or report['extracted'][0]['sha256']!=sha(data):raise ValueError('Single component FDI readback failed')
    return target
def rebuild_cab(source,locations,rules,work,log,budget):
    source=Path(source);work=Path(work);work.mkdir()
    meta=cabinet.parse(source)
    log('Procesando '+source.name+' · '+str(len(meta['entries']))+' miembros')
    if meta['flags']&3:raise ValueError('Continued NT cabinet requires an explicit cabinet-set profile')
    names=[e['name'] for e in meta['entries']]
    if len({n.casefold() for n in names})!=len(names):raise ValueError('Duplicate cabinet member')
    budget(sum(e['size'] for e in meta['entries'])*3)
    report=fdi.extract(source,work/'original',names,mode='memory');payloads=report.pop('_data');write_json(work/'original-FDI.json',report)
    if not report['Microsoft_FDICopy_success'] or report['callback_errors'] or len(payloads)!=len(names):raise ValueError('Original CAB could not be fully extracted')
    # One existing member is also needed as a loose Setup file. Keep only that
    # source, rather than thousands of redundant uncompressed copies.
    for name,data in payloads.items():
        if name.casefold()=='inport.sys':(work/'original'/name).write_bytes(data)
    groups={}
    for e in meta['entries']:groups.setdefault(e['folder'],[]).append(e)
    streams={};changes={};expected={};modified=False
    for number,entries in groups.items():
        if number>=len(meta['folders']):raise ValueError('Invalid or continued cabinet folder')
        data=bytearray();folder_changed=False;original_cursor=0
        for e in sorted(entries,key=lambda x:x['offset']):
            if e['offset']!=original_cursor:raise ValueError('CAB folder has unsupported gaps or overlaps')
            old=payloads.pop(e['name'])
            if len(old)!=e['size']:raise ValueError('CAB member size mismatch')
            original_cursor+=len(old)
            loc=locations+'|'+e['name'].lower();new=rules.apply(loc,old)
            if new!=old:folder_changed=True;modified=True
            changes[meta['name'],e['field']]=(len(new),len(data))
            data+=new;expected[e['name'].casefold()]=sha(new)
        if folder_changed:
            budget(len(data)*2)
            streams[meta['name'],number]=[cabinet.data_block(p,n) for p,n in cabinet.compress(data)]
    if not modified:return source,dict(changed=False,members_verified=len(names))
    rebuilt=cabinet.rebuild(meta,streams,changes);target=work/source.name;target.write_bytes(rebuilt)
    after=cabinet.parse(target)
    before_meta=[(e['name'],e['date'],e['time'],e['attributes'],e['folder']) for e in meta['entries']]
    if before_meta!=[(e['name'],e['date'],e['time'],e['attributes'],e['folder']) for e in after['entries']]:raise ValueError('CAB member metadata changed')
    if (meta['set_id'],meta['index'],meta['flags'])!=(after['set_id'],after['index'],after['flags']):raise ValueError('CAB set metadata changed')
    result=fdi.extract(target,work/'verified',names,mode='hash');write_json(work/'rebuilt-FDI.json',result)
    actual={e['name'].casefold():e['sha256'] for e in result['extracted']}
    if not result['Microsoft_FDICopy_success'] or result['callback_errors'] or actual!=expected:raise ValueError('Complete CAB member readback failed')
    log('CAB verificado '+source.name+' · '+str(len(names))+' miembros')
    return target,dict(changed=True,members_verified=len(names),source_sha256=digest(source),output_sha256=digest(target),member_metadata_preserved=True)

