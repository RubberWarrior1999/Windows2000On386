"""Extract selected CAB members through Microsoft's host Cabinet.dll FDI API.

This tests the host FDI implementation, not Windows 9x Setup itself.
All reads/writes stay within the explicitly selected CAB directory/output.
"""
import ctypes as C
from pathlib import Path
import json,hashlib,argparse,io
I=C.c_ssize_t;U=C.c_uint;P=C.c_void_p;L=C.c_int32
class ERF(C.Structure):_fields_=[('erfOper',C.c_int),('erfType',C.c_int),('fError',C.c_int)]
class NOTIFY(C.Structure):
 _fields_=[('cb',L),('psz1',C.c_char_p),('psz2',C.c_char_p),('psz3',C.c_char_p),('pv',P),('hf',I),('date',C.c_ushort),('time',C.c_ushort),('attribs',C.c_ushort),('setID',C.c_ushort),('iCabinet',C.c_ushort),('iFolder',C.c_ushort),('fdie',C.c_int)]
ALLOC=C.CFUNCTYPE(P,U);FREE=C.CFUNCTYPE(None,P);OPEN=C.CFUNCTYPE(I,C.c_char_p,C.c_int,C.c_int);READ=C.CFUNCTYPE(U,I,P,U);WRITE=C.CFUNCTYPE(U,I,P,U);CLOSE=C.CFUNCTYPE(C.c_int,I);SEEK=C.CFUNCTYPE(L,I,L,C.c_int);NOTIFIER=C.CFUNCTYPE(I,C.c_int,C.POINTER(NOTIFY))
def extract(cab,out,names,mode='files'):
 if mode not in ('files','memory','hash'):raise ValueError('Invalid FDI output mode')
 cab=Path(cab).resolve();out=Path(out).resolve()
 if out.exists():raise ValueError('FDI output directory must be new')
 out.mkdir(parents=True,exist_ok=False)
 wanted={n.lower() for n in names};files={};events=[];errors=[];copied=[];output_names={};records={};payloads={}
 system=C.create_unicode_buffer(32768)
 if not C.windll.kernel32.GetSystemDirectoryW(system,len(system)):raise OSError('System directory unavailable')
 crt=C.CDLL(str(Path(system.value)/'msvcrt.dll'));crt.malloc.argtypes=[C.c_size_t];crt.malloc.restype=P;crt.free.argtypes=[P];crt.free.restype=None
 def alloc(n):return crt.malloc(n)
 def free(p):crt.free(p)
 def add(f):
  handle=max(files.keys(),default=100)+1;files[handle]=f;return handle
 def openfile(name,flags,mode):
  try:
   # FDI receives a virtual ASCII directory. Python opens the real Unicode
   # path through its callbacks, including hosts with non-ANSI user names.
   virtual=name.decode('ascii');prefix='_w2k_fdi_\\'
   if not virtual.startswith(prefix) or flags&3:raise ValueError('Unexpected FDI input path')
   leaf=virtual[len(prefix):]
   if Path(leaf).name!=leaf or leaf!=cab.name:raise ValueError('Unexpected FDI cabinet')
   p=cab
   return add(p.open('rb'))
  except Exception as e:errors.append(str(e));return -1
 def read(handle,p,n):
  try:b=files[handle].read(n);C.memmove(p,b,len(b));return len(b)
  except Exception as e:errors.append(str(e));return 0xffffffff
 def write(handle,p,n):
  try:return files[handle].write(C.string_at(p,n))
  except Exception as e:errors.append(str(e));return 0xffffffff
 def close(handle):
  try:
   f=files.pop(handle)
   if handle in output_names and mode!='files':
    name=output_names.pop(handle);data=f.getvalue()
    records[name]=dict(name=name,bytes=len(data),sha256=hashlib.sha256(data).hexdigest())
    if mode=='memory':payloads[name]=data
   f.close();return 0
  except Exception as e:errors.append(str(e));return -1
 def seek(handle,n,whence):
  try:return files[handle].seek(n,whence)
  except Exception as e:errors.append(str(e));return -1
 def notify(kind,ptr):
  n=ptr.contents;name=(n.psz1 or b'').decode('mbcs') if kind in (1,2,4) else ''
  event={'type':kind}
  if name:event['name']=name
  if kind==4:event['error']=n.fdie
  events.append(event)
  try:
   if kind==2:
    if name.lower() not in wanted:return 0
    assert Path(name).name==name and name not in ('.','..')
    if name.lower() in {x.lower() for x in copied}:raise ValueError('Duplicate output notification')
    copied.append(name);handle=add((out/name).open('xb') if mode=='files' else io.BytesIO());output_names[handle]=name;return handle
   if kind==3:return int(close(n.hf)==0)
   if kind==4:
    return 0 if n.fdie==0 and (cab.parent/name).is_file() else -1
   return 0
  except Exception as e:errors.append(str(e));return -1
 callbacks=[ALLOC(alloc),FREE(free),OPEN(openfile),READ(read),WRITE(write),CLOSE(close),SEEK(seek)]
 notifier=NOTIFIER(notify);dll=C.CDLL(str(Path(system.value)/'cabinet.dll'));erf=ERF()
 dll.FDICreate.argtypes=[ALLOC,FREE,OPEN,READ,WRITE,CLOSE,SEEK,C.c_int,C.POINTER(ERF)];dll.FDICreate.restype=P
 dll.FDICopy.argtypes=[P,C.c_char_p,C.c_char_p,C.c_int,NOTIFIER,P,P];dll.FDICopy.restype=C.c_int
 dll.FDIDestroy.argtypes=[P];dll.FDIDestroy.restype=C.c_int
 ctx=dll.FDICreate(*callbacks,-1,C.byref(erf));assert ctx
 try:ok=bool(dll.FDICopy(ctx,cab.name.encode('ascii'),b'_w2k_fdi_\\',0,notifier,None,None))
 finally:
  dll.FDIDestroy(ctx)
  for f in files.values():f.close()
 extracted=[{'name':n,'bytes':(out/n).stat().st_size,'sha256':hashlib.sha256((out/n).read_bytes()).hexdigest()} for n in copied] if mode=='files' else [records[n] for n in copied if n in records]
 result={'cab':str(cab),'cab_sha256':hashlib.sha256(cab.read_bytes()).hexdigest(),'Microsoft_FDICopy_success':ok,'ERF':[erf.erfOper,erf.erfType,erf.fError],'callback_errors':errors,'requested_members':names,'extracted':extracted,'events':events,'host_API_only':True,'output_mode':mode}
 if mode=='memory':result['_data']=payloads
 return result
