"""Shared offline engine for Windows2000On386 GUI and command line."""
from pathlib import Path
import datetime,gzip,importlib.metadata,os,shutil,subprocess,sys,time,threading
from .util import independent_paths,read_json,write_json,digest,sha,within,check_file
from . import media,patching
class Cancelled(RuntimeError):pass
class Builder:
    def __init__(self,app,source,work,output,profile='w2k386',log=print,cancel=None,reserve_gib=10,max_new_gib=4,budget_root=None):
        self.app=Path(app).resolve();self.profile=read_json(self.app/'profiles'/(profile+'.json'))
        if self.profile.get('format')!='windows2000on386-profile-v1':raise ValueError('Invalid Windows 2000 profile')
        if sys.platform!='win32':raise ValueError('This builder uses Cabinet.dll and expand.exe on a Windows host')
        if importlib.metadata.version('pycdlib')!='1.22.0':raise ValueError('Install the validated pycdlib 1.22.0')
        self.source,self.work,self.output=independent_paths(source,work,output)
        if self.output.suffix.casefold()!='.iso':raise ValueError('La salida debe tener extensión .iso')
        if not self.source.is_file():raise ValueError('Select a supported Windows 2000 ISO')
        self.cancel=cancel or threading.Event();self.log=log
        self.reserve=int(reserve_gib*2**30);self.maximum=int(max_new_gib*2**30)
        if self.reserve<0 or self.maximum<=0:raise ValueError('Invalid storage limits')
        self.budget_root=Path(budget_root).resolve() if budget_root else self.work
        self.samples=[];self.cached_used=(0,0)
        self.event('Comprobando SHA-256 de la ISO de entrada')
        self.source_identity=dict(bytes=self.source.stat().st_size,sha256=digest(self.source))
        self.source_match=next((x for x in self.profile['sources'] if all(x[k]==v for k,v in self.source_identity.items())),None)
        if not self.source_match:raise ValueError('ISO no compatible. SHA-256 '+self.source_identity['sha256']+'. Consulte los medios admitidos en README.es.md.')
        media.check_volume(self.source);self.rules=patching.Rules(self.app,self.profile)
        self.state=dict(format='windows2000on386-build-state-v1',profile=profile,status='preflight',completed=[],source=dict(path=str(self.source),**self.source_identity),started_UTC=datetime.datetime.now(datetime.timezone.utc).isoformat(),normal_boot=True,forced_basic_video=False,VM_started=False,host_registry_modified=False,fresh_install_validated=False)
        self.budget(self.source.stat().st_size*2)
    def event(self,message):
        self.log(message)
        if self.work.exists():
            with (self.work/'BUILD.log').open('a',encoding='utf8') as f:f.write(datetime.datetime.now(datetime.timezone.utc).isoformat()+' '+message+'\n')
    def budget(self,extra=0):
        if self.cancel.is_set():raise Cancelled('Creación cancelada; se conservaron el estado y los archivos parciales.')
        free=min(shutil.disk_usage(self.work.parent).free,shutil.disk_usage(self.output.parent).free)
        now=time.monotonic()
        if now-self.cached_used[0]>5 or not self.cached_used[0]:
            used=sum(p.stat().st_size for p in self.budget_root.rglob('*') if p.is_file()) if self.budget_root.exists() else 0
            self.cached_used=(now,used)
        used=self.cached_used[1]
        for p in [self.output,self.output.with_suffix(self.output.suffix+'.partial')]:
            if p.exists() and not p.is_relative_to(self.budget_root):used+=p.stat().st_size
        self.samples.append(dict(UTC=datetime.datetime.now(datetime.timezone.utc).isoformat(),free_bytes=free,project_bytes=used,prospective_bytes=extra))
        if free<self.reserve+extra:raise ValueError('Espacio insuficiente para esta etapa y la reserva configurada.')
        if used+extra>self.maximum:raise ValueError('Se alcanzó el presupuesto de almacenamiento; se conserva el checkpoint.')
    def checkpoint(self,stage):
        self.state.update(status=stage,updated_UTC=datetime.datetime.now(datetime.timezone.utc).isoformat())
        self.state['completed'].append(stage);write_json(self.work/'BUILD-STATE.json',self.state)
    def run(self):
        self.work.mkdir();write_json(self.work/'PROFILE.json',self.profile)
        try:
            manifest=media.snapshot(self.source,self.work,self.profile,self.event);self.checkpoint('source-certified')
            overrides={};cabs=[];normal=[];cab_originals={};member_aliases=[]
            for index,row in enumerate(manifest['files']):
                path=row['iso_path'];self.budget(0)
                base=media.logical(path).split('/')[-1];key=patching.Rules.key(path)
                relevant=key in self.rules.rows or any(k.startswith(key+'|') for k in self.rules.rows)
                setup=base.casefold() in ('txtsetup.sif','winnt.sif','boot.ini')
                if not relevant and not setup:continue
                folder=self.work/'components'/('item-%04d'%index);folder.mkdir(parents=True)
                original=folder/base
                with self.source.open('rb') as f,original.open('xb') as out:
                    f.seek(row['offset']);left=row['bytes']
                    while left:
                        data=f.read(min(left,1024*1024))
                        if not data:raise ValueError('Truncated source component')
                        out.write(data);left-=len(data)
                if digest(original)!=row['sha256']:raise ValueError('Source component changed during extraction')
                if any(k.startswith(key+'|') for k in self.rules.rows):
                    new,report=patching.rebuild_cab(original,path,self.rules,folder/'cabinet',self.event,self.budget)
                    cabs.append(dict(location=path,**report))
                    cab_originals[key]=folder/'cabinet'/'original'
                    if new!=original:overrides[path]=new
                    continue
                raw=original.read_bytes();compressed=base.endswith('_');single_meta=None
                if compressed:
                    expanded=folder/self.rules.rows[key]['name']
                    if raw[:4]==b'MSCF':old,single_meta=patching.unpack_single(original,folder/'single-original',expanded.name)
                    else:
                        self.native('expand.exe',[original,expanded]);old=expanded.read_bytes()
                else:old=raw
                new=self.rules.apply(path,old)
                if setup:
                    new,changes=patching.normalize_setup(new,setup_boot=base.casefold() in ('txtsetup.sif','winnt.sif'))
                    if changes:normal.append(dict(location=path,changes=changes));self.event('Arranque normal configurado en '+path)
                normalize_member=single_meta and single_meta['entries'][0]['name'].casefold()!=self.rules.rows[key]['name'].casefold()
                if normalize_member:
                    member_aliases.append(dict(location=path,before=single_meta['entries'][0]['name'],after=self.rules.rows[key]['name']))
                    self.event('Nombre interno CAB normalizado '+path)
                if new==old and not normalize_member:continue
                target=folder/'patched'/((self.rules.rows.get(key) or {}).get('name',base));target.parent.mkdir()
                target.write_bytes(new)
                if compressed:
                    packed=folder/('new-'+base)
                    if single_meta:patching.pack_single(single_meta,new,packed,folder/'single-verified',name=target.name)
                    else:
                        os.utime(target,(self.profile['epoch'],self.profile['epoch']))
                        self.native('makecab.exe',['/D','CompressionType=MSZIP',target,packed])
                        verified=folder/'readback.bin';self.native('expand.exe',[packed,verified])
                        if verified.read_bytes()!=new:raise ValueError('Compressed main component readback mismatch')
                    overrides[path]=packed
                else:overrides[path]=target
                self.event('Componente verificado '+path)
            present={patching.Rules.key(r['iso_path']) for r in manifest['files']}
            for item in self.profile.get('additions',[]):
                if patching.Rules.key(item['location']) in present:continue
                origin=cab_originals.get(patching.Rules.key(item['from_cabinet']))
                if origin is None:raise ValueError('Required original cabinet was not extracted')
                member=next((p for p in origin.iterdir() if p.name.casefold()==item['member'].casefold()),None)
                if member is None or digest(member)!=item['source_sha256']:raise ValueError('Added file source identity mismatch')
                data=self.rules.apply(item['location'],member.read_bytes())
                if sha(data)!=item['target_sha256']:raise ValueError('Added component target mismatch')
                folder=self.work/'additions'/item['name'];folder.mkdir(parents=True)
                target=folder/item['name'];target.write_bytes(data)
                path=item['location']+';1';packed=folder/'packed.bin'
                if item['compress']:
                    os.utime(target,(self.profile['epoch'],self.profile['epoch']))
                    self.native('makecab.exe',['/D','CompressionType=MSZIP',target,packed])
                    verified=folder/'readback.bin';self.native('expand.exe',[packed,verified])
                    if verified.read_bytes()!=data:raise ValueError('Added compressed component readback mismatch')
                else:packed=target
                overrides[path]=packed
                manifest['files'].append(dict(iso_path=path,logical=item['location'].lstrip('/'),joliet_paths=[item['location']],bytes=packed.stat().st_size,sha256=digest(packed),offset=0,is_added=True))
                self.event('Archivo añadido desde el medio original '+path)
            write_json(self.work/'SOURCE-MAP.json',manifest)
            self.rules.finish();self.checkpoint('components-certified')
            # Boot flags and display policy are normalized, never a security/signature policy.
            self.state.update(changes=self.rules.changes,cabinets=cabs,normal_setup_changes=normal,cabinet_alias_normalizations=member_aliases)
            items={k:dict(path=v.relative_to(self.work).as_posix(),bytes=v.stat().st_size,sha256=digest(v)) for k,v in overrides.items()}
            cp=dict(format='windows2000on386-master-v1',source=self.state['source'],profile_sha256=digest(self.app/'profiles'/('w2k386.json')),source_map=dict(path='SOURCE-MAP.json',bytes=(self.work/'SOURCE-MAP.json').stat().st_size,sha256=digest(self.work/'SOURCE-MAP.json')),overrides=items,epoch=self.profile['epoch'],boot=dict(path=manifest['boot']['path'],bytes=manifest['boot']['bytes'],sha256=manifest['boot']['sha256']))
            write_json(self.work/'MASTER-INPUTS.json',cp);self.checkpoint('master-inputs-certified')
            iso=media.master(manifest,overrides,self.work,self.output,self.profile['epoch'],self.event,self.budget)
            if digest(self.source)!=self.source_identity['sha256']:raise ValueError('Input ISO identity changed')
            self.state.update(iso=iso,storage=self.samples);self.checkpoint('complete')
            write_json(self.output.with_suffix(self.output.suffix+'.build.json'),self.state)
            with self.output.with_suffix(self.output.suffix+'.sha256').open('x',encoding='utf8') as f:f.write(iso['sha256']+'  '+self.output.name+'\n')
            self.event('ISO creada y verificada · '+str(self.output));return self.state
        except BaseException as e:
            self.state.update(status='cancelled' if isinstance(e,Cancelled) else 'incomplete',error=type(e).__name__+': '+str(e),storage=self.samples)
            write_json(self.work/'BUILD-STATE.json',self.state);self.event(self.state['error']);raise
    def native(self,name,args):
        self.budget(0);system=Path(os.environ['SystemRoot'])/'System32'/name
        result=subprocess.run([str(system),*map(str,args)],capture_output=True,creationflags=0x08000000,timeout=600)
        if result.returncode:raise ValueError(name+' falló: '+(result.stdout+result.stderr).decode('cp1252',errors='replace')[-1500:])
def resume_master(app,work,output,log=print,reserve_gib=10):
    app,work,output=map(lambda x:Path(x).resolve(),(app,work,output))
    cp=read_json(work/'MASTER-INPUTS.json')
    if cp.get('format')!='windows2000on386-master-v1' or digest(app/'profiles/w2k386.json')!=cp['profile_sha256']:raise ValueError('Checkpoint or profile mismatch')
    if output.is_relative_to(work) or any(p.exists() for p in [output,output.with_suffix(output.suffix+'.partial'),output.with_suffix(output.suffix+'.build.json'),output.with_suffix(output.suffix+'.sha256')]):raise ValueError('Choose a new independent output')
    source=Path(cp['source']['path']).resolve()
    if source==output:raise ValueError('Output cannot replace source')
    check_file(source,cp['source']);check_file(within(work,cp['source_map']['path']),cp['source_map']);check_file(within(work,cp['boot']['path']),cp['boot'])
    manifest=read_json(work/cp['source_map']['path'])
    if Path(manifest['source']).resolve()!=source:raise ValueError('Source map mismatch')
    overrides={}
    for key,row in cp['overrides'].items():p=within(work,row['path']);check_file(p,row);overrides[key]=p
    def budget(extra=0):
        if shutil.disk_usage(output.parent).free<reserve_gib*2**30+extra:raise ValueError('Insufficient space and reserve')
    fd=os.open(work/'MASTER.lock',os.O_WRONLY|os.O_CREAT|os.O_EXCL)
    try:
        os.write(fd,str(os.getpid()).encode());os.close(fd)
        result=media.master(manifest,overrides,work,output,cp['epoch'],log,budget)
        write_json(output.with_suffix(output.suffix+'.build.json'),dict(resumed_master_only=True,iso=result,fresh_install_validated=False))
        with output.with_suffix(output.suffix+'.sha256').open('x') as f:f.write(result['sha256']+'  '+output.name+'\n')
        return result
    finally:(work/'MASTER.lock').unlink()

