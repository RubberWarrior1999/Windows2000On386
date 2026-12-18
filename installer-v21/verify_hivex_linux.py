import ctypes as C,json
from pathlib import Path
W=Path(__file__).resolve().parent
l=C.CDLL('/mnt/c/Users/user/Downloads/vista-overdrive-acpi/tools/root/usr/lib/x86_64-linux-gnu/libhivex.so.0',use_errno=True)
def fn(n,ret,*args):
 f=getattr(l,n);f.restype=ret;f.argtypes=list(args);return f
op=fn('hivex_open',C.c_void_p,C.c_char_p,C.c_int);root=fn('hivex_root',C.c_size_t,C.c_void_p);child=fn('hivex_node_get_child',C.c_size_t,C.c_void_p,C.c_size_t,C.c_char_p);value=fn('hivex_node_get_value',C.c_size_t,C.c_void_p,C.c_size_t,C.c_char_p);raw=fn('hivex_value_value',C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(C.c_int),C.POINTER(C.c_size_t));close=fn('hivex_close',C.c_int,C.c_void_p)
libc=C.CDLL(None);libc.free.argtypes=[C.c_void_p]
h=op(str(W/'SYSTEM.patched').encode(),0);assert h
plan=json.loads((W/'registry-plan.json').read_text());checked=0
try:
 for x in plan['changes']:
  node=root(h)
  for part in x['key'].split('\\'):node=child(h,node,part.encode());assert node
  v=value(h,node,x['name'].encode());assert v
  kind=C.c_int();length=C.c_size_t();ptr=raw(h,v,C.byref(kind),C.byref(length));assert ptr
  data=C.string_at(ptr,length.value);libc.free(ptr)
  expected=x['value'].to_bytes(4,'little') if x['type']==4 else (x['value']+'\0').encode('utf-16le')
  assert kind.value==x['type'] and data==expected,x;checked+=1
finally:close(h)
out=dict(status='PASS',library='libhivex',reopened_from_disk=True,values_verified=checked)
(W/'hivex-readback.json').write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out))
