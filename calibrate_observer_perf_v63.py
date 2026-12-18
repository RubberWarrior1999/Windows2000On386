"""Synthetic CPU/PIT/vector6 fixture. This is not a Windows instruction-cost result."""
import ctypes as C
from ctypes import wintypes as W
import inspect,json,os,re,shutil,struct,subprocess,sys,time
from perf_storage_v59 import R,sha
from observer_reader_perf_v63 import Reader,probe,NT4
sys.path.insert(0,str(NT4))
import boolean_bench_v24 as b
import boot_86box_private_v14 as private
OUT=R/'reports/performance-v63/observer-calibration'

def build():
    OUT.mkdir(exist_ok=False);b.BENCH=OUT/'rom';b.PROFILES=[b.PROFILES[0]];b.CASES=[];b.build()
    vm=b.BENCH/'am386-dx40';shutil.copytree(NT4/'superopt-v32/profile-runtime/emulator52/roms/video',vm/'roms/video')
    code='''mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x90000;cli;cld;
    mov [0x80008],edx;mov dword ptr [0x80000],0x63c00001;
    mov al,0x34;out 0x43,al;xor al,al;out 0x40,al;out 0x40,al;
    mov word ptr [0x71000],55;mov dword ptr [0x71002],0x70000;
    lea eax,[ud_handler];mov word ptr [0x70030],ax;shr eax,16;mov word ptr [0x70036],ax;mov word ptr [0x70032],8;mov word ptr [0x70034],0x8e00;lidt [0x71000];
    call clock;mov [0x80010],eax;.byte 15,11;
    mov ecx,10000;sum_loop:add ebx,1;dec ecx;jnz sum_loop;.byte 15,11;
    call clock;mov edx,[0x80010];sub edx,eax;and edx,65535;mov [0x80014],edx;
    mov edi,0x82000;mov dword ptr [edi],0;mov ecx,500;
    xadd_loop:mov eax,1;lock xadd [edi],eax;dec ecx;jnz xadd_loop;
    mov eax,[edi];mov [0x80018],eax;mov ecx,3000000;flush_loop:dec ecx;jnz flush_loop;
    mov dword ptr [0x80000],0x63c0d00d;stop:hlt;jmp stop;
    clock:xor eax,eax;out 0x43,al;in al,0x40;mov ah,al;in al,0x40;xchg al,ah;movzx eax,ax;ret;
    ud_handler:push eax;mov eax,[esp+4];cmp byte ptr [eax],0xf0;jne short_two;add dword ptr [esp+4],4;jmp ud_done;
    short_two:add dword ptr [esp+4],2;ud_done:pop eax;iretd;'''
    raw=b.core.assemble(code,0x10000)
    ud2=[0x10000+i for i in range(len(raw)-1) if raw[i:i+2]==b'\x0f\x0b'];assert len(ud2)==2
    xadd=0x10000+raw.index(bytes.fromhex('f00fc107'))
    payload=raw+bytes(0xe000-len(raw))+bytes.fromhex('0000000000000000ffff0000009acf00ffff00000092cf00')
    rom=next((vm/'roms/machines/asus386').glob('*.bin'));data=bytearray(rom.read_bytes());data[0x1000:0x1000+len(payload)]=payload;rom.write_bytes(data)
    native_add=0x10000+raw.index(bytes.fromhex('83c301'))
    (OUT/'targets.txt').write_text('10000 0 0 '+raw[:4].hex()+'\n'+f'{xadd:x} 0 1 f00fc107\n{native_add:x} 0 2 83c301\n')
    # Check the host ABI against the same CPU table header used by the build.
    header=R.parent/'86box-eisa-master-local/source/src/cpu/cpu_table.h'
    generated=(R/'reports/performance-v63/profiler-r2/nt4_profile_v32.h').read_text()
    rowtype=re.search(r'typedef struct \{uint32_t pc,dir,teb,cpl,kind,n,phase;.*?\} p43_row;',generated).group(0)
    text='#include <stdint.h>\n#include <stddef.h>\n#include "'+header.as_posix()+'"\n'+rowtype+'\n_Static_assert(sizeof(p43_row)==120,"row");\n_Static_assert(offsetof(p43_row,negative_debits)==112,"unknown debit");\n_Static_assert(sizeof(void*)==8,"ptr");\n_Static_assert(offsetof(CPU,rspeed)==24,"speed");\n_Static_assert(offsetof(CPU,multi)==32,"multi");\n_Static_assert(offsetof(cpu_family_t,internal_name)==24,"name");\n'
    (OUT/'cpu-layout.c').write_text(text)
    gcc=R.parent/'86box-ezra-local/deps/ucrt64/bin/gcc.exe';env=dict(os.environ);env['PATH']=str(gcc.parent)+';'+env.get('PATH','')
    p=subprocess.run([str(gcc),'-c',str(OUT/'cpu-layout.c'),'-o',str(OUT/'cpu-layout.obj')],env=env,capture_output=True,text=True,creationflags=0x08000000)
    (OUT/'cpu-layout.log').write_text(p.stdout+p.stderr);assert p.returncode==0,p.stderr
    (OUT/'plan.json').write_text(json.dumps(dict(UD2=ud2,XADD=xadd,native_add=native_add,ROM_SHA256=sha(rom),CPU_header_SHA256=sha(header),source_SHA256=sha(__file__),clock_only_no_Windows_cost_transfer=True),indent=2))
    print('OBSERVER_FIXTURE_BUILT')

def run():
    reader=Reader();exe=reader.exe;vm=OUT/'rom/am386-dx40';dest=OUT/'run';dest.mkdir(exist_ok=False)
    app=R.parent/'86box-eisa-master-local/app';deps=R.parent/'86box-ezra-local/deps/ucrt64/bin'
    os.environ['PATH']=str(app)+';'+str(deps)+';'+os.environ.get('PATH','');os.environ['QT_QPA_PLATFORM_PLUGIN_PATH']=str(app/'plugins/platforms')
    os.environ['W2K_PROFILE_V63_CFG']=str(OUT/'targets.txt');os.environ['W2K_UD63_OUTPUT']=str(dest/'UD')
    user=C.WinDLL('user32',use_last_error=True);k=C.WinDLL('kernel32',use_last_error=True)
    user.CreateDesktopW.argtypes=[W.LPCWSTR,W.LPCWSTR,C.c_void_p,W.DWORD,W.DWORD,C.c_void_p];user.CreateDesktopW.restype=W.HANDLE;user.CloseDesktop.argtypes=[W.HANDLE]
    desktop='W2KV63Cal'+str(os.getpid());handle=user.CreateDesktopW(desktop,None,None,0,0x87,None);assert handle,C.get_last_error()
    k.CreateProcessW.argtypes=[W.LPCWSTR,W.LPWSTR,C.c_void_p,C.c_void_p,W.BOOL,W.DWORD,C.c_void_p,W.LPCWSTR,C.POINTER(private.STARTUPINFO),C.POINTER(private.PROCESSINFO)];k.CreateProcessW.restype=W.BOOL
    k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];k.CloseHandle.argtypes=[W.HANDLE];k.TerminateProcess.argtypes=[W.HANDLE,W.UINT]
    si=private.STARTUPINFO();si.cb=C.sizeof(si);si.lpDesktop='winsta0\\'+desktop;si.dwFlags=1;si.wShowWindow=0;pi=private.PROCESSINFO()
    args=[str(exe),'-P',str(vm),'-R',str(vm/'roms'),'-L',str(dest/'86box.log')];command=C.create_unicode_buffer(subprocess.list2cmdline(args));paused=False
    try:
        assert k.CreateProcessW(str(exe),command,None,None,False,0x08000000,None,str(app),C.byref(si),C.byref(pi)),C.get_last_error();k.CloseHandle(pi.hThread)
        for step in range(12):
            assert k.WaitForSingleObject(pi.hProcess,10000)==258
            assert reader.nt.NtSuspendProcess(pi.hProcess)==0;paused=True
            ram,result=reader.capture(pi.hProcess);marker=struct.unpack_from('<I',ram,0x80000)[0]
            if marker==0x63c0d00d:break
            assert reader.nt.NtResumeProcess(pi.hProcess)==0;paused=False
        assert marker==0x63c0d00d,'Fixture timeout, not a Windows failure'
        (dest/'RAM.bin').write_bytes(ram);result['PIT_ticks']=struct.unpack_from('<I',ram,0x80014)[0];result['memory']=struct.unpack_from('<I',ram,0x80018)[0]
        result['reset_signature']=struct.unpack_from('<I',ram,0x80008)[0]
        (dest/'result.json').write_text(json.dumps(result,indent=2))
        plan=json.loads((OUT/'plan.json').read_text());rows=[x for g in result['groups'] for x in g['rows']]
        marks=[next(x for x in rows if x['pc']==pc) for pc in plan['UD2']];x=next(x for x in rows if x['pc']==plan['XADD'])
        assert all(m['attempts']==m['UD']==1 and not m['possible_inflight'] for m in marks)
        assert x['attempts']==x['UD']==500 and result['memory']==0 and result['reset_signature']==0x308
        cpu=result['actual_CPU'];assert cpu['family']=='am386dx' and cpu['hz']==40000000 and cpu['multiplier']==1 and cpu['bus_hz']==40000000
        cycles=marks[1]['first']-marks[0]['first'];pit=result['PIT_ticks']*40000000/1193182
        assert abs(cycles-pit)<max(500,.02*pit),(cycles,pit)
        assert all(g['overflow']==0 for g in result['groups'])
        assert all(x['negative_dispatch_debits']==0 for x in rows)
        targets=[t for g in result['groups'] for t in g['targets']]
        add=next(t for t in targets if t['pc']==plan['native_add']);invalid=next(t for t in targets if t['pc']==plan['XADD'])
        assert add['byte_matches']==10000 and invalid['byte_matches']==0,(add,invalid)
        report=dict(passed=True,model_cycles_between_UD2=cycles,PIT_cycle_equivalent=pit,CPU=cpu,XADD_attempts=x['attempts'],XADD_UD=x['UD'],UD2_deliveries=2,host_paused_snapshot=True,source_kernel_offsets_imported=False,ROM_fixture_not_Windows_handler=True,Windows_instruction_costs_certified=False,result_SHA256=sha(dest/'result.json'),exe_SHA256=sha(exe))
        (OUT/'qualification.json').write_text(json.dumps(report,indent=2));print('OBSERVER_CPU_PIT_UD_QUALIFIED',cycles,pit)
    finally:
        if pi.hProcess:
            if k.WaitForSingleObject(pi.hProcess,0)==258:k.TerminateProcess(pi.hProcess,0);k.WaitForSingleObject(pi.hProcess,5000)
            k.CloseHandle(pi.hProcess)
        user.CloseDesktop(handle)

if __name__=='__main__':build() if sys.argv[1]=='build' else run()
