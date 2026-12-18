/* Real GetDateFormatW consumer. Only this process's COW code page is changed. */
DWORD v67_math_rows[84][32];
static BYTE *math_base;
static const BYTE math_old10[]={0x8b,0xd0,0x6b,0xd2,0xf6,0x03,0xda,0x48,0x83,0xf8,0x08};
static const BYTE math_new10[]={0x29,0xda,0x8d,0x1c,0x13,0x83,0xe8,0x01,0x83,0xf8,0x08};
static const BYTE math_old100[]={0x8b,0xc8,0x6b,0xc9,0x9c,0x03,0xd9,0x83,0xf8,0x03};
static const BYTE math_new100[]={0x89,0xd1,0x29,0xd9,0x8d,0x5a,0x00,0x83,0xf8,0x03};
static WCHAR math_expected[40][256];
static DWORD math_returns[40],math_errors[40];
static volatile DWORD math_variant,math_debug_armed,math_owned_tid;
static DWORD math_equal(const BYTE*a,const BYTE*b,DWORD n){while(n--)if(*a++!=*b++)return FALSE;return TRUE;}
static BOOL math_patch(DWORD variant){
 DWORD old,again,i;BYTE *page=math_base+0x4d000;
 if(!VirtualProtect(page,4096,PAGE_EXECUTE_READWRITE,&old)){failures++;return FALSE;}
 for(i=0;i<sizeof(math_old10);i++)math_base[0x4d922+i]=(variant&1)?math_new10[i]:math_old10[i];
 for(i=0;i<sizeof(math_old100);i++)math_base[0x4d8a6+i]=(variant&2)?math_new100[i]:math_old100[i];
 if(!VirtualProtect(page,4096,old,&again)||!FlushInstructionCache(GetCurrentProcess(),page,4096)){failures++;return FALSE;}
 if(!math_equal(math_base+0x4d922,(variant&1)?math_new10:math_old10,sizeof(math_old10))||!math_equal(math_base+0x4d8a6,(variant&2)?math_new100:math_old100,sizeof(math_old100))){failures++;return FALSE;}
 return TRUE;
}
static int math_date(DWORD test,WCHAR*out,int count){
 SYSTEMTIME s;DWORD i;for(i=0;i<sizeof(s);i++)((BYTE*)&s)[i]=0;
 s.wYear=(test&1)?2026:2000;s.wMonth=(test%12)+1;s.wDay=(test%27)+1;
 if(test>=32){
  s.wYear=test==32?1900:(test==36?1599:2000);s.wMonth=test==35?13:2;s.wDay=test==32?29:28;
  return GetDateFormatW(0x409,0,&s,0,out,test==33?1:(test==34?0:count));
 }
 /* NULL format permits the documented alternate calendar flag. */
 return GetDateFormatW((test&16)?0x409:0x40d,((test&2)?DATE_LONGDATE:DATE_SHORTDATE)|((test&4)?DATE_USE_ALT_CALENDAR:0),&s,0,out,count);
}
static LONG WINAPI math_handler(EXCEPTION_POINTERS*p){
 DWORD pc=p->ContextRecord->Eip,slot,offset;DWORD*r=v67_math_rows[math_variant];
 if(!math_debug_armed||GetCurrentThreadId()!=math_owned_tid||p->ExceptionRecord->ExceptionCode!=EXCEPTION_SINGLE_STEP)return EXCEPTION_CONTINUE_SEARCH;
 if(pc==(DWORD)math_base+0x4d922){slot=0;offset=4;if((ULONGLONG)p->ContextRecord->Eax*10+p->ContextRecord->Edx!=p->ContextRecord->Ebx||p->ContextRecord->Edx>=10)r[3]++;}
 else if(pc==(DWORD)math_base+0x4d8a6){slot=1;offset=12;if((ULONGLONG)p->ContextRecord->Eax*100+p->ContextRecord->Edx!=p->ContextRecord->Ebx||p->ContextRecord->Edx>=100)r[3]++;}
 else return EXCEPTION_CONTINUE_SEARCH;
 r[1+slot]++;r[offset]=p->ContextRecord->Eax;r[offset+1]=p->ContextRecord->Edx;r[offset+2]=p->ContextRecord->Ebx;r[offset+3]=p->ContextRecord->EFlags;
 p->ContextRecord->Dr6=0;p->ContextRecord->EFlags|=0x10000;return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD WINAPI math_worker(void*unused){
 WCHAR out[256];DWORD t,error,j;int n;DWORD*r=v67_math_rows[math_variant];
 for(t=0;t<37;t++){
  for(j=0;j<256;j++)out[j]=0xa5a5;
  SetLastError(0);n=math_date(t,out,256);error=GetLastError();r[20]++;
  if(!math_variant){math_returns[t]=n;math_errors[t]=error;for(j=0;j<256;j++)math_expected[t][j]=out[j];}
  else if(n!=(int)math_returns[t]||(!n&&error!=math_errors[t])||!math_equal((BYTE*)out,(BYTE*)math_expected[t],512))r[3]++;
  if(!n)r[21]++;
 }
 return r[3];
}
static void math_functional(void){
 DWORD v,i,id,code,wait;CONTEXT context;HANDLE thread;WCHAR warm[256];
 math_base=(BYTE*)GetModuleHandleA("kernel32.dll");
 if(!math_base||!math_equal(math_base+0x4d922,math_old10,sizeof(math_old10))||!math_equal(math_base+0x4d8a6,math_old100,sizeof(math_old100))){failures++;v67_math_rows[0][30]=1;return;}
 math_date(7,warm,256);SetUnhandledExceptionFilter(math_handler);
 for(v=0;v<3;v++){
  if(!math_patch(v))break;math_variant=v;math_debug_armed=1;
  thread=CreateThread(0,65536,math_worker,0,CREATE_SUSPENDED,&id);
  if(!thread){failures++;break;}math_owned_tid=id;
  for(i=0;i<sizeof(context);i++)((BYTE*)&context)[i]=0;
  context.ContextFlags=CONTEXT_DEBUG_REGISTERS;context.Dr0=(DWORD)math_base+0x4d922;context.Dr1=(DWORD)math_base+0x4d8a6;context.Dr7=5;
  if(!SetThreadContext(thread,&context)||ResumeThread(thread)==0xffffffffu){failures++;break;}
  wait=WaitForSingleObject(thread,120000);v67_math_rows[v][22]=wait;code=0xffffffffu;
  if(wait!=WAIT_OBJECT_0){failures++;ExitProcess(98);} /* Never patch while worker is live. */
  if(!GetExitCodeThread(thread,&code)||code)failures++;v67_math_rows[v][23]=code;CloseHandle(thread);math_debug_armed=0;
 }
 math_patch(0);SetUnhandledExceptionFilter(0);
 /* Missing real API hits is an unclosed coverage gate, not an OS failure. */
}
static volatile DWORD math_sink;
static DWORD math_timed(DWORD n,DWORD*r,DWORD at){
 LARGE_INTEGER a,b;DWORD i,sum=0;WCHAR out[256];
 QueryPerformanceCounter(&a);for(i=0;i<n;i++)sum+=math_date(7,out,256);QueryPerformanceCounter(&b);
 math_sink=sum;r[at]=a.LowPart;r[at+1]=a.HighPart;r[at+2]=b.LowPart;r[at+3]=b.HighPart;r[at+4]=sum;
 return b.LowPart-a.LowPart;
}
static void math_timing(void){
 static const DWORD sizes[3]={256,1024,4096};DWORD candidate,level,aa,repeat,leg,variant,index=12,warm,oldclass;int oldpriority;LARGE_INTEGER frequency;WCHAR out[256];
 if(!math_base||v67_math_rows[0][30])return;
 if(!QueryPerformanceFrequency(&frequency)){failures++;return;}
 v67_math_rows[4][1]=frequency.LowPart;v67_math_rows[4][2]=frequency.HighPart;v67_math_rows[4][3]=(DWORD)math_base;
 v67_math_rows[4][6]=math_returns[7];v67_math_rows[4][7]=fnv((BYTE*)math_expected[7],512);
 math_patch(0);v67_math_rows[4][4]=VirtualLock(math_base+0x4c000,8192);v67_math_rows[4][5]=VirtualLock(v67_math_rows,sizeof(v67_math_rows));
 if(!v67_math_rows[4][4]||!v67_math_rows[4][5]){failures++;return;}
 oldclass=GetPriorityClass(GetCurrentProcess());oldpriority=GetThreadPriority(GetCurrentThread());
 if(!SetPriorityClass(GetCurrentProcess(),HIGH_PRIORITY_CLASS)||!SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_HIGHEST))failures++;
 for(candidate=1;candidate<=2;candidate++)for(level=0;level<3;level++)for(aa=0;aa<2;aa++)for(repeat=0;repeat<6;repeat++){
  DWORD*r=v67_math_rows[index++];r[1]=candidate;r[2]=sizes[level];r[3]=aa;r[4]=repeat&1;
  for(leg=0;leg<4;leg++){
   variant=((leg==1||leg==2)^(repeat&1))?candidate:0;if(aa)variant=0;
   if(!math_patch(variant))goto done;
   for(warm=0;warm<32;warm++)math_sink=math_date(7,out,256);
   r[6+leg]=math_timed(sizes[level],r,10+leg*5);
   if(r[14+leg*5]!=math_returns[7]*sizes[level])failures++;
  }
 }
done:
 math_patch(0);SetThreadPriority(GetCurrentThread(),oldpriority);SetPriorityClass(GetCurrentProcess(),oldclass);
 VirtualUnlock(math_base+0x4c000,8192);
}
static void math_campaign(void){DWORD i;math_functional();math_timing();for(i=0;i<84;i++){v67_math_rows[i][0]=i;v67_math_rows[i][31]=fnv((BYTE*)v67_math_rows[i],124);}}
