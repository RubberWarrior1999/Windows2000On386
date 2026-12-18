"""Verify non-PE legacy payloads rather than treating them as missed NT drivers."""
from pathlib import Path
import sys,json,hashlib,struct
R=Path(__file__).resolve().parent;O=R/'reports'/sys.argv[1];sys.path.insert(0,str(R.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
data=json.loads((O/'inventory.json').read_text());f=FAT16(R/'vm/windows2000-386-v14/windows2000-v14-2gb.img');excluded=[];errors=[]
previous=json.loads((O/'non-pe-exclusions.json').read_text()) if (O/'non-pe-exclusions.json').exists() else []
try:
 for e in data['summary']['source_errors']:
  source=e['source']
  if not isinstance(source,str):errors.append(e);continue
  if source.startswith('installed:'):raw=f.content(source[10:]);name=Path(source).name
  elif source.startswith('cache:'):
   cab,name=source[6:].split('!',1);raw=(O/'cabinets'/Path(cab).stem.lower()/name).read_bytes()
  elif source.startswith('iso:'):
   path=source[4:];folder=O/'media'/hashlib.sha256(path.encode()).hexdigest()[:12];compressed=Path(path).name.lower()
   payload=[q for q in folder.iterdir() if q.name.lower()!=compressed and q.is_file()]
   if len(payload)!=1:errors.append(dict(e,payload_candidates=[x.name for x in payload]));continue
   raw=payload[0].read_bytes();name=payload[0].name
  else:errors.append(e);continue
  reason=None;signature=None
  if raw.startswith(b'MZ'):
   nt=struct.unpack_from('<I',raw,0x3c)[0] if len(raw)>=64 else len(raw);signature=raw[nt:nt+4].hex() if nt<len(raw) else 'e_lfanew outside file'
   if raw[nt:nt+2] in [b'NE',b'LE',b'LX']:reason='Legacy NE/LE/LX image, not an NT PE32 driver'
   elif name.lower().endswith('.exe') and raw[nt:nt+4]!=b'PE\0\0':reason='DOS MZ executable, not an NT PE32 driver'
  elif raw.startswith(b'RIFF') and raw[8:12]==b'DLS ':reason='RIFF DLS sound bank, not executable code'
  elif name.upper()=='TE_PROT.SY' and raw.startswith(b'TE_1TR6.SY'):reason='ISDN protocol/firmware container, not an NT PE32 driver'
  if reason:excluded.append({'source':source,'expanded_name':name,'size':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'signature':signature or raw[:16].hex(),'reason':reason,'original_parse_note':e['error']})
  else:errors.append(e)
finally:f.close()
data['summary']['excluded']+=excluded;data['summary']['source_errors']=errors;data['summary']['verified_legacy_non_pe_payloads']=len(previous)+len(excluded)
(O/'non-pe-exclusions.json').write_text(json.dumps(previous+excluded,indent=2),encoding='utf-8');(O/'inventory.json').write_text(json.dumps(data,indent=2),encoding='utf-8')
print(json.dumps({'verified_exclusions':len(excluded),'remaining_errors':errors},indent=2));assert not errors
