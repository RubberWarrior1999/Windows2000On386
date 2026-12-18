"""Read-only preservation of DLL-cache copy errors; never load guest DLLs."""
from pathlib import Path
import sys,json,hashlib,datetime,re,struct
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit'),str(R.parent/'xp486-cpuid/tools/python')]
from inspect_installed_boot import FAT16
import pefile,capstone
O=R/'reports'/('v17-copy-signature-'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
O.mkdir(exist_ok=False)
f=FAT16(R/'vm/windows2000-386-v17/windows2000-v17-2gb.img')
targets={'FP4AMSFT.DLL','FP4AWEL.DLL','FPMMC.DLL','SETA9C.TMP','SETAAE.TMP','SETABD.TMP','SETUPAPI.DLL','WINTRUST.DLL','SOFTPUB.DLL','SFC.DLL','KERNEL32.DLL','CRYPT32.DLL'}
report={'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'read_only':True,'live_nonatomic':True,'binaries':[],'logs':{},'messages':[], 'matching_paths':[]}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.skipdata=True
try:
 for path in f.files:
  name=path.rsplit('/',1)[-1]
  if name.startswith(('FP4','FPMMC','SETA9','SETAA','SETAB')):report['matching_paths'].append(path)
  if name in targets and path.startswith('/WINNT.1/'):
   raw=f.content(path);h=hashlib.sha256(raw).hexdigest();saved=name+'-'+h[:12]+'.bin';(O/saved).write_bytes(raw)
   row={'path':path,'size':len(raw),'sha256':h,'preserved':saved}
   try:
    p=pefile.PE(data=raw);row.update(base=hex(p.OPTIONAL_HEADER.ImageBase),checksum=hex(p.OPTIONAL_HEADER.CheckSum),size_of_image=p.OPTIONAL_HEADER.SizeOfImage,embedded_security_directory_size=p.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size)
    row['imports']={d.dll.decode(errors='replace'):[i.name.decode(errors='replace') if i.name else '#'+str(i.ordinal) for i in d.imports] for d in getattr(p,'DIRECTORY_ENTRY_IMPORT',[])}
    row['exports']=[e.name.decode(errors='replace') for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if e.name]
    candidates=[]
    for s in p.sections:
     if s.Characteristics&0x20000000:
      for i in md.disasm(s.get_data()[:min(s.SizeOfRawData,s.Misc_VirtualSize)],s.VirtualAddress):
       if i.mnemonic.removeprefix('lock ') in ('cmpxchg','xadd','bswap','cmpxchg8b'):
        candidates.append({'rva':hex(i.address),'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str})
    row['linear_disassembly_candidates_not_execution_proof']=candidates
    row['candidate_count']=len(candidates)
    def messages(node):
     for e in node.entries:
      if hasattr(e,'directory'):yield from messages(e.directory)
      elif hasattr(e,'data'):
       yield p.get_data(e.data.struct.OffsetToData,e.data.struct.Size)
    for root in getattr(getattr(p,'DIRECTORY_ENTRY_RESOURCE',None),'entries',[]):
     if root.id!=11:continue
     for blob in messages(root.directory):
      count=struct.unpack_from('<I',blob)[0]
      for n in range(count):
       low,high,off=struct.unpack_from('<III',blob,4+n*12)
       for msgid in range(low,high+1):
        length,flags=struct.unpack_from('<HH',blob,off);assert length>=4
        txt=blob[off+4:off+length].decode('utf-16le' if flags&1 else 'cp1252',errors='replace').strip('\0\r\n ')
        if any(t in txt.lower() for t in ('no signature was present','install failed, attempting','signature of the file','digital signature')):
         report['messages'].append({'module_path':path,'message_id':hex(msgid),'text':txt})
        off+=length
   except pefile.PEFormatError:row['pe']=False
   report['binaries'].append(row)
  if name=='DRWTSN32.LOG' or (path.startswith('/WINNT.1/') and name in ('SETUPAPI.LOG','SETUPACT.LOG','SETUPERR.LOG')):
   raw=f.content(path);s=raw.decode('utf-16le' if raw.startswith(b'\xff\xfe') else 'cp1252',errors='replace')
   s=re.sub(r'(?i)\b[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}\b','[REDACTED]',s)
   s=re.sub(r'(?im)^.*(?:ProductKey|Product Key|ProductID|Product ID).*$', '[REDACTED]',s)
   saved=path.strip('/').replace('/','_')+'.txt';(O/saved).write_text(s,encoding='utf-8')
   report['logs'][path]={'size':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'preserved_redacted':saved}
finally:f.close()
(O/'analysis.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
print(json.dumps({'report':str(O),'binaries':[{k:r.get(k) for k in ('path','sha256','size','candidate_count','embedded_security_directory_size')} for r in report['binaries']],'logs':report['logs'],'messages':report['messages'],'matching_paths':report['matching_paths']},indent=2))
