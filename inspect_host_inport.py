"""Read-only InPort state, validated using its timer callback back pointer."""
from pathlib import Path
import ctypes as C,sys,struct,json,hashlib,datetime
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid'))
import probe_guest_memory as p
pid=int(sys.argv[1]);label=sys.argv[2]
assert label.replace('-','').isalnum()
assert hashlib.sha256((R/'emulator52/86Box.exe').read_bytes()).hexdigest()=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
h=p.k.OpenProcess(0x410,False,pid);assert h
try:
    name=C.create_unicode_buffer(32768);n=p.W.DWORD(32768)
    assert p.k.QueryFullProcessImageNameW(h,0,name,C.byref(n))
    assert Path(name.value).resolve()==(R/'emulator52/86Box.exe').resolve()
    found=[]
    for region in p.regions(h):
        # Guest RAM cannot contain host pointers; skip large guest allocations.
        if region.Type!=0x20000 or region.Protect!=4 or region.RegionSize>=64<<20:continue
        for offset in range(0,region.RegionSize,1<<20):
            try:b=p.read(h,region.BaseAddress+offset,min((1<<20)+112,region.RegionSize-offset))
            except OSError:continue
            at=0
            needle=struct.pack('<iii',0x23c,5,2)
            while True:
                at=b.find(needle,at)
                if at<0:break
                start=at-8;at+=1
                if start<0 or start+104>len(b):continue
                address=region.BaseAddress+offset+start
                if address%8:continue
                raw=b[start:start+104]
                flags=struct.unpack_from('<I',raw,20)[0]
                if flags&~31 or not flags&1:continue
                # mouse_t.timer is at +48; pc_timer_t.priv is at +32.
                if struct.unpack_from('<Q',raw,80)[0]!=address:continue
                period=struct.unpack_from('<d',raw,40)[0]
                if period not in (0.0,1000000/30,20000.0,10000.0,5000.0):continue
                found.append({'address':hex(address),'current_buttons':raw[0],
                              'control':hex(raw[1]),'command':raw[4],
                              'x':struct.unpack_from('<b',raw,6)[0],'y':struct.unpack_from('<b',raw,7)[0],
                              'base':'0x23c','irq':5,'buttons':2,'flags':hex(flags),
                              'hold':bool(flags&4),'timer_interrupt':bool(flags&8),
                              'data_interrupt':bool(flags&16),'timer_enabled':struct.unpack_from('<i',raw,36)[0],
                              'period_us':period,'timer_flags':struct.unpack_from('<I',raw,56)[0],
                              'timer_callback':hex(struct.unpack_from('<Q',raw,72)[0]),
                              'timer_self_pointer_verified':True})
    out={'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'pid':pid,
         'read_only':True,'non_atomic':True,'candidates':found}
finally:p.k.CloseHandle(h)
folder=R/'reports'/label;folder.mkdir(exist_ok=True)
(folder/'host-inport.json').write_text(json.dumps(out,indent=2)+'\n')
print(json.dumps(out,indent=2))
