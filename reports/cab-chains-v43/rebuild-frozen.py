from pathlib import Path
import sys,json,struct,subprocess,hashlib,collections,os,re
R=Path(r'C:\Users\user\Downloads');O=Path('C:\\Users\\user\\Downloads\\win2000-386-plan\\reports\\cab-chains-v43')
sys.path.insert(0,str(R/'386-cpu-identification-audit/iso-update'));from microsoft_fdi import extract
sha=lambda b:hashlib.sha256(b).hexdigest()
def parse(path):
 b=path.read_bytes()
 if b[:4]!=b'MSCF':return None
 flags=struct.unpack_from('<H',b,30)[0]
 if flags&~3:return None
 p=36;links=[]
 for _ in range(2*bool(flags&1)+2*bool(flags&2)):
  end=b.index(0,p);links.append(b[p:end].decode('cp1252'));p=end+1
 fs=[]
 for n in range(struct.unpack_from('<H',b,26)[0]):
  off,count,typ=struct.unpack_from('<IHH',b,p+n*8);at=off;blocks=[]
  for _ in range(count):
   _,cd,cu=struct.unpack_from('<IHH',b,at);blocks.append({'compressed':cd,'uncompressed':cu});at+=8+cd
  fs.append({'index':n,'offset':off,'type':typ,'blocks':blocks,'stream':b[off:at]})
 at=struct.unpack_from('<I',b,16)[0];es=[]
 for _ in range(struct.unpack_from('<H',b,28)[0]):
  size,off,idx,date,time,attr=struct.unpack_from('<II4H',b,at);end=b.index(0,at+16);name=b[at+16:end].decode('cp1252')
  es.append({'name':name,'size':size,'offset':off,'folder':idx,'file_entry':at});at=end+1
 return {'cab':path.name.upper(),'path':path,'data':b,'folder_table':p,'folders':fs,'entries':es,'links':links}
def node(row,e):
 i=e['folder']
 if i==0xfffd:i=0
 elif i==0xfffe:i=len(row['folders'])-1
 elif i==0xffff:assert len(row['folders'])==1;i=0
 return row['cab'],i
manifest=json.loads((O/'patches.json').read_text());summaries=[]
for system in ['98fe','98se','me']:
 root=Path('C:\\Users\\user\\Downloads\\386-direct-kernel-lab\\r6\\media\\baseline-main')/system;out=O/'cabs'/system;out.mkdir(parents=True,exist_ok=True)
 patches={n:Path(v['path'])for n,v in manifest[system].items()}
 expected={n:v['allowed_source_sha256']for n,v in manifest[system].items()}
 cabs={x['cab']:x for p in root.glob('*.CAB')if(x:=parse(p))is not None};previous={};following={}
 for row in cabs.values():
  if any(e['folder']in[0xfffe,0xffff]for e in row['entries']):
   nxt=row['links'][-2].upper();assert nxt in cabs,(system,nxt)
   a=(row['cab'],len(row['folders'])-1);z=(nxt,0);following[a]=z;previous[z]=a
 filters={n:set(v.get('source_cabinets',[]))for n,v in manifest[system].items()}
 matches=[(row,e)for row in cabs.values()for e in row['entries']if e['name'].lower()in patches and (not filters[e['name'].lower()]or row['cab'].upper()in filters[e['name'].lower()])]
 assert {e['name'].lower()for _,e in matches}==set(patches),(system,'missing CAB members',set(patches)-{e['name'].lower()for _,e in matches})
 # reuse_verified_build_inputs: only reuse exact source/payload/output hashes.
 cachepath=out/'build.json';cache=json.loads(cachepath.read_text())if cachepath.exists()else None
 reuse=bool(cache)
 if reuse:
  reuse=all(sha((root/x['cab']).read_bytes())==x['source_sha256']and Path(x['output']).exists()and sha(Path(x['output']).read_bytes())==x['output_sha256']for x in cache['builds'])
  reuse=reuse and all(m['expected_sha256']==sha(patches[m['name'].lower()].read_bytes())for chain in cache['chains']for m in chain['members']if m['patched'])
  reuse=reuse and {m['name'].lower()for chain in cache['chains']for m in chain['members']if m['patched']}==set(patches)
 if reuse:
  builds=cache['builds'];chain_reports=cache['chains'];print(system,'reusing exact built cabinet chains',flush=True)
 else:
  chains=[];seen=set()
  for row,e in matches:
   start=node(row,e)
   while start in previous:start=previous[start]
   if start in seen:continue
   chain=[start]
   while chain[-1]in following:chain.append(following[chain[-1]])
   assert not seen.intersection(chain);seen.update(chain);chains.append(chain)
  streams={};changes={};chain_reports=[]
  for index,chain in enumerate(chains):
   es={};blocks=[]
   for name,i in chain:
    row=cabs[name];blocks += [(name,i,v)for v in row['folders'][i]['blocks']]
    for e in row['entries']:
     if node(row,e)==(name,i):es.setdefault((e['offset'],e['name'].lower()),{**e,'cab':name})
   es=sorted(es.values(),key=lambda e:e['offset']);originaldir=out/('original-'+str(index));originaldir.mkdir(exist_ok=True)
   for name in dict.fromkeys(e['cab']for e in es):
    names=[e['name']for e in es if e['cab']==name];r=extract(cabs[name]['path'],originaldir,names);assert r['Microsoft_FDICopy_success']and not r['callback_errors'],r
   raw=bytearray();oldcursor=0;members=[]
   for e in es:
    assert e['offset']==oldcursor,(system,chain,e,oldcursor)
    old=(originaldir/e['name']).read_bytes();assert len(old)==e['size'];oldcursor+=len(old);replacement=patches.get(e['name'].lower())
    if replacement and e['name'].lower()in expected:assert sha(old)in expected[e['name'].lower()],(system,e['name'],'original binary mismatch',sha(old),expected[e['name'].lower()])
    data=replacement.read_bytes()if replacement else old
    newoffset=len(raw);raw.extend(data)
    for cabname,i in chain:
     for ce in cabs[cabname]['entries']:
      if ce['offset']==e['offset']and ce['name'].lower()==e['name'].lower()and node(cabs[cabname],ce)==(cabname,i):changes[(cabname,ce['file_entry'])]=(len(data),newoffset)
    members.append({'name':e['name'],'original_size':len(old),'output_size':len(data),'original_sha256':sha(old),'expected_sha256':sha(data),'patched':bool(replacement)})
   assert oldcursor==sum(v['uncompressed']for _,_,v in blocks)
   rawfile=out/('raw-'+str(index)+'.bin');rawfile.write_bytes(raw);single=out/('single-'+str(index)+'.cab')
   r=subprocess.run(['C:/Windows/System32/makecab.exe','/D','CompressionType=MSZIP',str(rawfile),str(single)],capture_output=True,text=True);assert r.returncode==0
   one=parse(single);assert one and len(one['folders'])==1;comp=[];b=single.read_bytes();at=one['folders'][0]['offset']
   for block in one['folders'][0]['blocks']:comp.append((b[at+8:at+8+block['compressed']],block['uncompressed']));at+=8+block['compressed']
   # Move cabinet cuts by the growth of preceding files. Normal (unspanned)
   # members must still finish in their original cabinet. Keep one split
   # compressed frame at every existing continuation link.
   cuts=[];oldprefix=0
   for n,(cabname,folderindex)in enumerate(chain[:-1]):
    oldprefix+=sum(v['uncompressed']for v in cabs[cabname]['folders'][folderindex]['blocks'])
    growth=sum(m['output_size']-m['original_size']for e,m in zip(es,members)if e['offset']+e['size']<=oldprefix)
    cut=(oldprefix+growth)//32768
    cut=max(cuts[-1]if cuts else 0,min(cut,len(comp)-1));cuts.append(cut)
   for n,(payload,cu)in enumerate(comp):
    owner=sum(c<n for c in cuts);owners=[owner]
    while owner<len(cuts)and cuts[owner]==n:owner+=1;owners.append(owner)
    group=[(chain[v][0],chain[v][1],{'compressed':len(payload),'uncompressed':cu})for v in owners]
    assert len(payload)>=len(group);pos=0;total=sum(x[2]['compressed']for x in group)
    for j,(name,i,v)in enumerate(group):
     count=len(payload)-pos if j==len(group)-1 else max(1,min(len(payload)-pos-(len(group)-j-1),len(payload)*v['compressed']//total))
     fragment=payload[pos:pos+count];pos+=count;uncomp=cu if j==len(group)-1 else 0
     streams.setdefault((name,i),[]).append(struct.pack('<IHH',0,count,uncomp)+fragment)
    assert pos==len(payload)
   chain_reports.append({'chain':chain,'members':members,'original_folder_bytes':oldcursor,'output_folder_bytes':len(raw)})
   print(system,'chain',index,'files',len(es),'growth',len(raw)-oldcursor,flush=True)
  builds=[]
  for name in sorted({n for n,i in streams}):
   row=cabs[name];b=row['data'];first=min(f['offset']for f in row['folders']);new=bytearray(b[:first])
   for i,f in enumerate(row['folders']):
    pieces=streams.get((name,i));payload=b''.join(pieces)if pieces else f['stream'];count=len(pieces)if pieces else len(f['blocks']);typ=1 if pieces else f['type']
    struct.pack_into('<IHH',new,row['folder_table']+i*8,len(new),count,typ);new.extend(payload)
   for e in row['entries']:
    if(name,e['file_entry'])in changes:struct.pack_into('<II',new,e['file_entry'],*changes[(name,e['file_entry'])])
   struct.pack_into('<I',new,8,len(new));dest=out/name;dest.write_bytes(new)
   builds.append({'cab':name,'source':str(row['path']),'source_sha256':sha(b),'output':str(dest),'output_sha256':sha(new),'original_names_folder_indices_continuation_markers_preserved':True,'sizes_offsets_updated_for_growth':True})
 validation=out/'validation';validation.mkdir(exist_ok=True)
 for p in root.glob('*.CAB'):
  dest=validation/p.name
  assert dest.parent.resolve()==validation.resolve()
  if dest.exists():dest.unlink()
  if (out/p.name).exists():dest.write_bytes((out/p.name).read_bytes())
  else:dest.write_bytes(p.read_bytes())
 (out/'build.json').write_text(json.dumps({'system':system,'builds':builds,'chains':chain_reports},indent=2))
 # Compare every file from each affected whole logical folder chain via FDI.
 verified=0;changed=0
 for index,chain in enumerate(chain_reports):
  target=out/('verified-'+str(index));target.mkdir(exist_ok=True)
  for name,i in chain['chain']:
   names=[e['name']for e in cabs[name]['entries']if node(cabs[name],e)==(name,i)]
   r=extract(validation/name,target,names);assert r['Microsoft_FDICopy_success']and not r['callback_errors'],(system,name,r['ERF'],r['callback_errors'])
  for member in chain['members']:
   data=(target/member['name']).read_bytes();assert sha(data)==member['expected_sha256'],(system,member['name'],'FDI mismatch');verified+=1;changed+=member['patched']
  print(system,'FDI chain',index,'verified',len(chain['members']),flush=True)
 summary={'system':system,'patched_files':len(patches),'changed_member_instances':changed,'folder_members_verified':verified,'modified_CABs':len(builds),'all_FDI_members_exact':True}
 summaries.append(summary);(O/'CAB-verification.json').write_text(json.dumps(summaries,indent=2))
 print(summary,flush=True)
