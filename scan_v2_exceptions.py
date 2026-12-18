"""Find plausible NT exception records in the saved RAM (candidates only)."""
from pathlib import Path
import sys,struct,json,collections
R=Path(__file__).resolve().parent;D=R/'reports'/sys.argv[1]
ram=(D/'guest-ram.bin').read_bytes();records=[]
for code in [0xc000001d,0xc0000005,0xc0000096,0xc00000fd]:
 needle=struct.pack('<I',code);at=0
 while True:
  at=ram.find(needle,at)
  if at<0:break
  if at+80<=len(ram):
   values=struct.unpack_from('<20I',ram,at)
   if values[1]<=3 and values[4]<=15 and 0x80000000<=values[3]<0x81000000:
    records.append({'physical':hex(at),'code':hex(code),'flags':values[1],
     'nested_record':hex(values[2]),'exception_address':hex(values[3]),
     'number_parameters':values[4],'parameters':[hex(x) for x in values[5:5+values[4]]]})
  at+=1
print('Candidates by address',dict(collections.Counter((x['code'],x['exception_address']) for x in records)))
for x in records:print(json.dumps(x))
(D/'exception-record-candidates.json').write_text(json.dumps(records,indent=2),encoding='utf-8')
