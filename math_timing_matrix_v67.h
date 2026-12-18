static volatile DWORD timing_sink;
static DWORD time_date_calls(DWORD n,DWORD*r,DWORD at){
 LARGE_INTEGER a,b;DWORD i,sum=0;WCHAR out[256];
 for(i=0;i<256;i++)out[i]=0xa5a5; a.QuadPart=0;b.QuadPart=0; if(!QueryPerformanceCounter(&a)){failures++;return 0;}for(i=0;i<n;i++)sum+=date_case(7,out,256);if(!QueryPerformanceCounter(&b))failures++;
 if(equal((BYTE*)out,(BYTE*)expected[0],512))r[5]|=1u<<((at-10)/5);else failures++; timing_sink=sum;r[at]=a.LowPart;r[at+1]=a.HighPart;r[at+2]=b.LowPart;r[at+3]=b.HighPart;r[at+4]=sum;
 return b.LowPart-a.LowPart;
}
static void run_date_matrix(void){
 static const DWORD sizes[3]={256,1024,4096};DWORD candidate,level,aa,repeat,leg,variant,index=12,warm,oldclass;int oldpriority;LARGE_INTEGER frequency;WCHAR out[256];
 if(!base||v67_math_rows[0][30])return;
 if(!QueryPerformanceFrequency(&frequency)){failures++;return;}
 v67_math_rows[4][1]=frequency.LowPart;v67_math_rows[4][2]=frequency.HighPart;v67_math_rows[4][3]=(DWORD)base;
 v67_math_rows[4][6]=returns[0];v67_math_rows[4][7]=fnv((BYTE*)expected[0],512);
 patch(0);v67_math_rows[4][4]=VirtualLock(base+0x4c000,8192);v67_math_rows[4][5]=VirtualLock(v67_math_rows,sizeof(v67_math_rows));
 if(!v67_math_rows[4][4]||!v67_math_rows[4][5]){failures++;return;}
 oldclass=GetPriorityClass(GetCurrentProcess());oldpriority=GetThreadPriority(GetCurrentThread());
 v67_math_rows[4][8]=oldclass;v67_math_rows[4][9]=oldpriority;v67_math_rows[4][10]=SetPriorityClass(GetCurrentProcess(),HIGH_PRIORITY_CLASS);v67_math_rows[4][11]=SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_HIGHEST);if(!oldclass||oldpriority==THREAD_PRIORITY_ERROR_RETURN||!v67_math_rows[4][10]||!v67_math_rows[4][11]){failures++;goto done;}
 for(candidate=1;candidate<=2;candidate++)for(level=0;level<3;level++)for(aa=0;aa<2;aa++)for(repeat=0;repeat<6;repeat++){
  DWORD*r=v67_math_rows[index++];r[1]=candidate;r[2]=sizes[level];r[3]=aa;r[4]=repeat&1;
  for(leg=0;leg<4;leg++){
   variant=((leg==1||leg==2)^(repeat&1))?candidate:0;if(aa)variant=0;
   if(!patch(variant))goto done;
   for(warm=0;warm<32;warm++)timing_sink=date_case(7,out,256);
   r[6+leg]=time_date_calls(sizes[level],r,10+leg*5);
   if(r[14+leg*5]!=returns[0]*sizes[level])failures++;
  }
  v67_math_rows[4][13]++;note(70,index-1,candidate,failures);
 }
done:
 if(!patch(0))failures++;v67_math_rows[4][12]=(SetThreadPriority(GetCurrentThread(),oldpriority)?1:0)|(SetPriorityClass(GetCurrentProcess(),oldclass)?2:0);if(v67_math_rows[4][12]!=3)failures++;
 VirtualUnlock(base+0x4c000,8192);
}
