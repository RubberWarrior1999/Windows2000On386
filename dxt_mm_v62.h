/* Included by the disposable guest workload; Windows 2000 SEH and COW A/B. */
typedef struct { DWORD v[9]; } MMSTATE;
typedef struct MMFRAME { struct MMFRAME *previous; void *handler; } MMFRAME;
static volatile DWORD mm_events,mm_failures;
static BYTE *mm_repair;
static DWORD mm_repair_bytes;
static DWORD mm_fault_kind[8],mm_fault_address[8],mm_fault_eip[8];
static BYTE mm_zeros[4096];

static int __cdecl mm_handler(EXCEPTION_RECORD *record,void *frame,CONTEXT *context,void *dispatcher) {
 DWORD k=mm_events,old;ULONG_PTR at;
 (void)frame;(void)dispatcher;
 if(record->ExceptionCode!=EXCEPTION_ACCESS_VIOLATION && record->ExceptionCode!=STATUS_GUARD_PAGE_VIOLATION)return 1;
 if(record->NumberParameters<2)return 1;at=record->ExceptionInformation[1];
 if(at<(ULONG_PTR)mm_repair || at>=(ULONG_PTR)(mm_repair+mm_repair_bytes))return 1;
 if(k>=8)return 1;mm_fault_kind[k]=(DWORD)record->ExceptionInformation[0];mm_fault_address[k]=(DWORD)at;mm_fault_eip[k]=context->Eip;mm_events=k+1;
 if(record->ExceptionCode==EXCEPTION_ACCESS_VIOLATION && !VirtualProtect(mm_repair,mm_repair_bytes,PAGE_READWRITE,&old))return 1;
 return 0; /* ExceptionContinueExecution: kernel/user SEH resumes faulting EIP. */
}

__attribute__((naked)) static void WINAPI mm_invoke(void *function,volatile LONG *target,MMSTATE *output) {
 __asm__ volatile(
  "pushfl; pushal; pushl 44(%esp);"
  "movl $0x12345678,%eax;movl $0x891abcde,%ecx;movl $0x76543210,%edx;movl $0xdeadbeef,%ebx;"
  "movl $0x23456789,%ebp;movl $0x87654321,%esi;movl $0x3456789a,%edi;pushl $0xad7;popfl;"
  "call *44(%esp);pushfl;pushal;movl 84(%esp),%edi;movl %esp,%esi;movl $9,%ecx;cld;rep movsl;"
  "popal;popfl;popal;popfl;ret $12");
}
__attribute__((naked)) static LONG WINAPI mm_fallback(volatile LONG *target) {
 __asm__ volatile("movl 4(%esp),%ecx;lock addl $7,(%ecx);movl $0x31415926,%eax;ret $4");
}
static void mm_record(const char *name,DWORD variant,DWORD mode,DWORD seed,MMSTATE *state,DWORD value,DWORD shared) {
 unsigned i;text(name);text(" variant ");hex(variant);text(" mode ");hex(mode);text(" seed ");hex(seed);text(" value ");hex(value);text(" shared ");hex(shared);text(" events ");hex(mm_events);text(" state");
 for(i=0;i<9;i++){text(" ");hex(state->v[i]);}text("\r\n");
 for(i=0;i<mm_events;i++){text("fault access ");hex(mm_fault_kind[i]);text(" address ");hex(mm_fault_address[i]);text(" EIP ");hex(mm_fault_eip[i]);text("\r\n");}
 FlushFileBuffers(output);
}
static void mm_tests(void) {
 BYTE *region=(BYTE*)VirtualAlloc(0,0x60000,MEM_RESERVE|MEM_COMMIT,PAGE_EXECUTE_READWRITE);
 volatile LONG *target=(volatile LONG*)VirtualAlloc(0,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
 DWORD seeds[]={0,0x7fffffff,0xffffffff,0x10203040};DWORD mode,seed,variant,old,i;MMSTATE results[2];DWORD values[2],events[2];MMFRAME frame;
 HMODULE k=GetModuleHandleA("KERNEL32.DLL");void *native=(void*)GetProcAddress(k,"InterlockedIncrement");
 text("MM62 BEGIN provider ");hex((DWORD)native);text("\r\n");if(!region||!target){text("MM62 ALLOCATION_FAILED\r\n");return;}
 for(mode=0;mode<5;mode++)for(seed=0;seed<4;seed++) {
  for(variant=0;variant<2;variant++) {
   const BYTE *body=variant?mm_new:mm_old;DWORD length=variant?sizeof(mm_new):sizeof(mm_old);
   VirtualProtect(region+0x1000,4096,PAGE_READWRITE,&old);VirtualProtect((void*)target,4096,PAGE_READWRITE,&old);
   for(i=0;i<length;i++)region[0x58a00+i]=body[i];FlushInstructionCache(GetCurrentProcess(),region+0x58a00,length);
   *(void**)(region+0x1090)=mode==4?(void*)mm_fallback:native;*target=(LONG)seeds[seed];mm_events=0;
   mm_repair=mode==3?region+0x1000:(BYTE*)target;mm_repair_bytes=4096;
   if(mode==1)VirtualProtect((void*)target,4096,PAGE_READONLY,&old);
   if(mode==2)VirtualProtect((void*)target,4096,PAGE_READWRITE|PAGE_GUARD,&old);
   if(mode==3)VirtualProtect(region+0x1000,4096,PAGE_NOACCESS,&old);
   __asm__ volatile("movl %%fs:0,%0":"=r"(frame.previous));frame.handler=(void*)mm_handler;__asm__ volatile("movl %0,%%fs:0"::"r"(&frame):"memory");
   mm_invoke(region+0x58a00,target,&results[variant]);
   __asm__ volatile("movl %0,%%fs:0"::"r"(frame.previous):"memory");
   values[variant]=(DWORD)*target;events[variant]=mm_events;mm_record("MM62",variant,mode,seed,&results[variant],values[variant],0);
  }
  for(i=0;i<9;i++)if(results[0].v[i]!=results[1].v[i])mm_failures++;
  if(values[0]!=values[1]||values[0]!=seeds[seed]+(mode==4?7:1)||events[0]!=events[1])mm_failures++;
  if(mode>=1&&mode<=3&&events[0]!=1)mm_failures++;
 }
 /* Fresh FILE_MAP_COPY views prove actual Windows COW data isolation. */
 for(seed=0;seed<4;seed++) {
  HANDLE file=CreateFileA(mm_cow_path,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,0,CREATE_ALWAYS,FILE_ATTRIBUTE_TEMPORARY,0);
  HANDLE mapping;volatile LONG *shared,*copy;LPVOID preferred=0;DWORD written;
  if(file==INVALID_HANDLE_VALUE){mm_failures++;continue;}for(i=0;i<4096;i++)mm_zeros[i]=0;*(DWORD*)mm_zeros=seeds[seed];WriteFile(file,mm_zeros,4096,&written,0);
  mapping=CreateFileMappingA(file,0,PAGE_READWRITE,0,4096,0);shared=mapping?(volatile LONG*)MapViewOfFile(mapping,FILE_MAP_READ,0,0,4096):0;
  if(!shared){mm_failures++;if(mapping)CloseHandle(mapping);CloseHandle(file);continue;}
  for(variant=0;variant<2;variant++) {
   const BYTE *body=variant?mm_new:mm_old;DWORD length=variant?sizeof(mm_new):sizeof(mm_old);
   copy=(volatile LONG*)MapViewOfFileEx(mapping,FILE_MAP_COPY,0,0,4096,preferred);if(!copy){mm_failures++;break;}preferred=(LPVOID)copy;
   VirtualProtect(region+0x1000,4096,PAGE_READWRITE,&old);for(i=0;i<length;i++)region[0x58a00+i]=body[i];FlushInstructionCache(GetCurrentProcess(),region+0x58a00,length);*(void**)(region+0x1090)=native;
   mm_events=0;mm_repair=(BYTE*)copy;mm_repair_bytes=4096;
   __asm__ volatile("movl %%fs:0,%0":"=r"(frame.previous));frame.handler=(void*)mm_handler;__asm__ volatile("movl %0,%%fs:0"::"r"(&frame):"memory");
   mm_invoke(region+0x58a00,copy,&results[variant]);__asm__ volatile("movl %0,%%fs:0"::"r"(frame.previous):"memory");
   values[variant]=(DWORD)*copy;mm_record("MM62COW",variant,5,seed,&results[variant],values[variant],(DWORD)*shared);
   if(values[variant]!=seeds[seed]+1||(DWORD)*shared!=seeds[seed]||mm_events)mm_failures++;UnmapViewOfFile((void*)copy);
  }
  if(variant==2){for(i=0;i<9;i++)if(results[0].v[i]!=results[1].v[i])mm_failures++;if(values[0]!=values[1])mm_failures++;}
  UnmapViewOfFile((void*)shared);CloseHandle(mapping);CloseHandle(file);
 }
 text("MM62 FAILURES ");hex(mm_failures);text("\r\nMM62 COMPLETE\r\n");FlushFileBuffers(output);
 VirtualFree(region,0,MEM_RELEASE);VirtualFree((void*)target,0,MEM_RELEASE);
}
