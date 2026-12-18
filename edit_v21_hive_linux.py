"""Apply a bounded JSON plan to a private guest hive using libhivex, under WSL."""
import ctypes as C,json,sys,os
from pathlib import Path
root=Path('/mnt/c/Users/user/Downloads/win2000-386-plan')
hive=Path(sys.argv[1]).resolve();planpath=Path(sys.argv[2]).resolve()
assert hive.is_relative_to(root/'installer-v21') and planpath.is_relative_to(root/'installer-v21')
lib=C.CDLL('/mnt/c/Users/user/Downloads/vista-overdrive-acpi/tools/root/usr/lib/x86_64-linux-gnu/libhivex.so.0',use_errno=True)
def api(name,ret,*args):
 f=getattr(lib,name);f.restype=ret;f.argtypes=list(args);return f
open_=api('hivex_open',C.c_void_p,C.c_char_p,C.c_int)
close=api('hivex_close',C.c_int,C.c_void_p)
root_=api('hivex_root',C.c_size_t,C.c_void_p)
child=api('hivex_node_get_child',C.c_size_t,C.c_void_p,C.c_size_t,C.c_char_p)
add=api('hivex_node_add_child',C.c_size_t,C.c_void_p,C.c_size_t,C.c_char_p)
class Value(C.Structure):
 _fields_=[('key',C.c_char_p),('t',C.c_int),('len',C.c_size_t),('value',C.c_void_p)]
set_=api('hivex_node_set_value',C.c_int,C.c_void_p,C.c_size_t,C.POINTER(Value),C.c_int)
commit=api('hivex_commit',C.c_int,C.c_void_p,C.c_char_p,C.c_int)
h=open_(os.fsencode(hive),4)
if not h:raise OSError(C.get_errno(),'hivex_open')
try:
 changes=json.loads(planpath.read_text())['changes']
 for x in changes:
  assert x['key'].startswith(('ControlSet001\\','ControlSet002\\'))
  node=root_(h)
  for part in x['key'].split('\\'):
   encoded=part.encode();n=child(h,node,encoded)
   if not n:n=add(h,node,encoded)
   if not n:raise OSError(C.get_errno(),'hivex_node_add_child')
   node=n
  raw=x['value'].to_bytes(4,'little') if x['type']==4 else (x['value']+'\0').encode('utf-16le')
  buf=C.create_string_buffer(raw);value=Value(x['name'].encode(),x['type'],len(raw),C.cast(buf,C.c_void_p))
  if set_(h,node,C.byref(value),0):raise OSError(C.get_errno(),'hivex_node_set_value')
 if commit(h,None,0):raise OSError(C.get_errno(),'hivex_commit')
finally:close(h)
print(json.dumps({'private_hive':str(hive),'changes':len(changes),'host_registry_untouched':True}))
