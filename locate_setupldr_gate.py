"""Locate and test the exact CPU gate; leaves loader and ISO unchanged.

The hypothetical JE->JMP is tested only in Unicorn memory. AC writability for
386 is modeled explicitly; these tests are not an actual 386 boot.
"""
from pathlib import Path
import sys,struct,hashlib,json,io
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
import pycdlib
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *

SOURCE=ROOT.parent/'Windows 2000 (SP4).iso'
SOURCE_SHA='75ae5e4980e074377d3f0c2ab2e82dff0e3f80400da13c8e2d5a1479d2ccda1f'
LOADER_SHA='c0fee221f5e23687a02912f158276c2dc9303c0f6992133835dfa0101982f892'
SITE=0x1f2c6
START=0x1f2bf
CONTINUE=0x1f2d3
REJECT=0x1f2c8
DETECTOR=0x28fd8
BASE=0x300000
CONTEXT=bytes.fromhex('e8149d000084c0740b686d230000e84e4a000059')
DETECTOR_BYTES=bytes.fromhex('0f20c05025fffffbff0f22c09c9c810c24000004009d9c599d580f22c032c081e1000004007502fec0c3')

def disasm(d,start,end):
 return [{'file_offset':hex(i.address),'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str}
  for i in Cs(CS_ARCH_X86,CS_MODE_32).disasm(d[start:end],start)]

def main():
 with SOURCE.open('rb') as f: source_hash=hashlib.file_digest(f,'sha256').hexdigest()
 assert source_hash==SOURCE_SHA
 c=pycdlib.PyCdlib();c.open(str(SOURCE));b=io.BytesIO()
 c.get_file_from_iso_fp(b,iso_path='/I386/SETUPLDR.BIN');d=b.getvalue()
 assert hashlib.sha256(d).hexdigest()==LOADER_SHA
 assert d==(ROOT/'expanded/setupldr.bin').read_bytes()
 records=[c.get_record(**a) for a in ({'iso_path':'/I386/SETUPLDR.BIN'}, {'joliet_path':'/I386/SETUPLDR.BIN'})]
 assert all(r.extent_location()==96868 and r.data_length==len(d) for r in records)
 absolute=records[0].extent_location()*2048+SITE
 c.close()
 assert d[START:START+len(CONTEXT)]==CONTEXT
 assert d[DETECTOR:DETECTOR+len(DETECTOR_BYTES)]==DETECTOR_BYTES
 assert START+5+struct.unpack_from('<i',d,START+1)[0]==DETECTOR
 assert SITE+2+d[SITE+1]==CONTINUE
 assert struct.unpack_from('<I',d,REJECT+1)[0]==0x236d
 assert 0x1f2cd+5+struct.unpack_from('<i',d,0x1f2ce)[0]==0x23d20

 table=0x36098; message_id=0x236d; message=None; blocks=[]
 for k in range(struct.unpack_from('<I',d,table)[0]):
  low,high,offset=struct.unpack_from('<III',d,table+4+k*12)
  blocks.append({'low':low,'high':high,'offset':hex(offset)})
  if not low<=message_id<=high:continue
  cur=table+offset
  for mid in range(low,message_id+1):
   size,flags=struct.unpack_from('<HH',d,cur)
   assert size>=4 and cur+size<=len(d)
   if mid==message_id:
    assert cur==0x37834 and flags==0
    message={'id':hex(mid),'entry_file_offset':hex(cur),'text_file_offset':hex(cur+4),
     'text':d[cur+4:cur+size].rstrip(b'\0').decode('ascii')}
   cur+=size
 assert message and message['text']=='Windows 2000 requires an 80486 or later processor.\r\n'

 tests=[]
 for hypothetical in (False,True):
  for ac_writable in (False,True):
   for flags in (0x2,0x202,0x8d7):
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(BASE,0x40000);u.mem_write(BASE,d)
    u.mem_map(0x400000,0x2000);u.reg_write(UC_X86_REG_ESP,0x401000)
    u.reg_write(UC_X86_REG_EFLAGS,flags)
    initial_cr0=u.reg_read(UC_X86_REG_CR0)
    if hypothetical:u.mem_write(BASE+SITE,b'\xeb')
    stops=[]
    def hook(uc,a,size,ctx):
     # The preceding POPFD attempts AC=1. Explicitly model 386's unwritable AC.
     if a==BASE+0x28fee and not ac_writable:
      uc.reg_write(UC_X86_REG_EFLAGS,uc.reg_read(UC_X86_REG_EFLAGS)&~0x40000)
     if a in (BASE+REJECT,BASE+CONTINUE):
      stops.append(a);uc.emu_stop()
    u.hook_add(UC_HOOK_CODE,hook)
    u.emu_start(BASE+START,BASE+0x29002,count=80)
    expected=BASE+CONTINUE if hypothetical or ac_writable else BASE+REJECT
    assert stops==[expected],stops
    al=u.reg_read(UC_X86_REG_EAX)&255
    assert al==int(not ac_writable)
    assert u.reg_read(UC_X86_REG_CR0)==initial_cr0
    assert u.reg_read(UC_X86_REG_ESP)==0x401000
    tests.append({'loader':'hypothetical JE->JMP in emulator memory' if hypothetical else 'original',
     'cpu_model':'486 AC writable' if ac_writable else '386 AC unwritable (explicit model)',
     'initial_eflags':hex(flags),'detector_al':al,
     'path':'continue' if stops[0]==BASE+CONTINUE else 'rejection entry',
     'cr0_preserved':True,'stack_balanced':True})
 # Also test TEST/Jcc independently of the detector for all possible AL values.
 branch_tests=[]
 for hypothetical in (False,True):
  for al in range(256):
   u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(BASE,0x40000);u.mem_write(BASE,d)
   if hypothetical:u.mem_write(BASE+SITE,b'\xeb')
   u.reg_write(UC_X86_REG_EAX,al);stops=[]
   def branch_hook(uc,a,size,ctx):
    if a in (BASE+REJECT,BASE+CONTINUE):stops.append(a);uc.emu_stop()
   u.hook_add(UC_HOOK_CODE,branch_hook)
   u.emu_start(BASE+0x1f2c4,BASE+CONTINUE+1,count=4)
   expected=BASE+CONTINUE if hypothetical or al==0 else BASE+REJECT
   assert stops==[expected] and u.reg_read(UC_X86_REG_EAX)==al
   branch_tests.append({'hypothetical_patch':hypothetical,'al':al,
    'path':'continue' if expected==BASE+CONTINUE else 'rejection entry'})
 report={'scope':'Exact SETUPLDR CPU gate identification, read-only source and ISO; no patched file produced',
  'source_iso':str(SOURCE),'source_sha256':source_hash,'loader_sha256':LOADER_SHA,
  'loader_size':len(d),'gate_file_offset':hex(SITE),'gate_bytes':d[SITE:SITE+2].hex(),
  'gate':'JE +0x0B; continue if detector AL=0; reject if AL!=0',
  'continue_file_offset':hex(CONTINUE),'rejection_entry_file_offset':hex(REJECT),
  'detector_file_offset':hex(DETECTOR),'detector_semantics':'Temporarily clears CR0.AM, tries EFLAGS.AC=1, restores flags and CR0; AL=1 if AC did not stick, AL=0 otherwise',
  'message_table_file_offset':hex(table),'message_blocks':blocks,'message':message,
  'iso_extent_lba':96868,'iso_absolute_gate_offset':hex(absolute),
  'iso_joliet_same_payload':True,'gate_disassembly':disasm(d,START,0x1f2e1),
  'detector_disassembly':disasm(d,DETECTOR,0x29002),
  'hypothetical_bypass':{'offset':hex(SITE),'before':'74 0b','after':'eb 0b','bytes_changed':1,
   'status':'In-memory tests only; not applied to any loader or ISO'},
  'detector_and_gate_tests':tests,'independent_branch_tests':branch_tests,
  'test_limit':'Unicorn with an explicitly modeled 386 AC restriction, not a real CPU/86Box boot; later compatibility not established'}
 (ROOT/'reports/setupldr-386-gate.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
 lines=['WINDOWS 2000 SETUPLDR: RAMA QUE RECHAZA EL 386',
  'Estado: localizada y comprobada; ISO y SETUPLDR originales sin modificar.',
  'Offset de archivo: 0x1F2C6. Original: 74 0B (JE).',
  'Si AL=0, salta a 0x1F2D3. Si AL!=0, entra en 0x1F2C8.',
  'Detector en 0x28FD8: AL=1 en modelo AC no escribible (386), AL=0 si AC escribible (486+).',
  'Mensaje 0x236D, entrada 0x37834, texto 0x37838: '+message['text'].strip(),
  'Tabla de mensajes: 0x36098. ISO9660 y Joliet: LBA 96868.',
  'Byte de rama dentro de la ISO: '+hex(absolute),
  'Bypass candidato: 74 0B -> EB 0B, un byte. Solo probado en memoria; no aplicado.',
  '12 casos detector+rama y 512 casos de AL pasaron en Unicorn.',
  'La limitación AC del 386 se modela explícitamente: no equivale a arranque 386 real.',
  'SHA256 SETUPLDR: '+LOADER_SHA,'SHA256 ISO: '+source_hash,'',
  'Desensamblado:']
 for label,key in [('Rama','gate_disassembly'),('Detector','detector_disassembly')]:
  lines.append(label)
  lines.extend(f"{i['file_offset']:>10}  {i['bytes']:<24} {i['asm']}" for i in report[key])
 (ROOT/'RAMA-SETUPLDR-386-ES.txt').write_text('\n'.join(lines)+'\n',encoding='utf-8')
 print(json.dumps({'gate_file_offset':hex(SITE),'bytes':'74 0B','iso_offset':hex(absolute),
  'message':message['text'].strip(),'detector_gate_cases':len(tests),'branch_cases':len(branch_tests),
  'source_modified':False},indent=2))

if __name__=='__main__':main()
