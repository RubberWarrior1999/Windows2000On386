/* Fixed register-only baseline. No hardware clock or global timer changes. */
DWORD v67_calibration_rows[8][32];
static void v67_calibration(void){
 static const DWORD loads[3]={262144,1048576,4194304};
 DWORD *meta=v67_calibration_rows[0],i,j,index=1,oldclass,regtype=0,bytes=4,mhz=0;int oldpriority;
 HKEY key;LONG status;LARGE_INTEGER frequency;SYSTEM_INFO info;
 frequency.LowPart=frequency.HighPart=0;
 meta[3]=VirtualLock(v67_calibration_rows,sizeof(v67_calibration_rows));if(!meta[3])meta[4]=GetLastError();
 meta[17]=QueryPerformanceFrequency(&frequency);meta[1]=frequency.LowPart;meta[2]=frequency.HighPart;
 status=RegOpenKeyExA(HKEY_LOCAL_MACHINE,"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",0,KEY_QUERY_VALUE,&key);
 if(status==ERROR_SUCCESS){status=RegQueryValueExA(key,"~MHz",0,&regtype,(BYTE*)&mhz,&bytes);RegCloseKey(key);}
 meta[5]=status;meta[6]=(status==ERROR_SUCCESS&&regtype==REG_DWORD&&bytes==4)?mhz:0;meta[7]=regtype;
 GetSystemInfo(&info);meta[13]=info.dwProcessorType;meta[14]=info.dwNumberOfProcessors;meta[16]=1;
 oldclass=GetPriorityClass(GetCurrentProcess());oldpriority=GetThreadPriority(GetCurrentThread());meta[8]=oldclass;meta[9]=oldpriority;
 if(!meta[3]||!meta[17]||!oldclass||oldpriority==THREAD_PRIORITY_ERROR_RETURN)goto seal;
 meta[10]=SetPriorityClass(GetCurrentProcess(),HIGH_PRIORITY_CLASS);meta[11]=SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_HIGHEST);
 if(meta[10]&&meta[11])for(i=0;i<3;i++)for(j=0;j<2;j++){
  DWORD*r=v67_calibration_rows[index++],n=loads[i],x=0x67abc123,remaining=n,flags=0;LARGE_INTEGER a,b;FILETIME ct,et,k0,u0,k1,u1;
  a.LowPart=a.HighPart=b.LowPart=b.HighPart=0;
  k0.dwLowDateTime=k0.dwHighDateTime=u0.dwLowDateTime=u0.dwHighDateTime=0;
  k1.dwLowDateTime=k1.dwHighDateTime=u1.dwLowDateTime=u1.dwHighDateTime=0;
  r[1]=n;r[2]=j;r[20]=GetPriorityClass(GetCurrentProcess());r[21]=GetThreadPriority(GetCurrentThread());
  if(GetProcessTimes(GetCurrentProcess(),&ct,&et,&k0,&u0))flags|=1;
  r[8]=GetTickCount();if(QueryPerformanceCounter(&a))flags|=2;
  __asm__ volatile("1: imull $1664525,%0,%0\n\taddl $1013904223,%0\n\tsubl $1,%1\n\tjnz 1b":"+&r"(x),"+&r"(remaining)::"cc");
  if(QueryPerformanceCounter(&b))flags|=4;r[9]=GetTickCount();
  if(GetProcessTimes(GetCurrentProcess(),&ct,&et,&k1,&u1))flags|=8;
  r[3]=x;r[4]=a.LowPart;r[5]=a.HighPart;r[6]=b.LowPart;r[7]=b.HighPart;
  r[10]=k0.dwLowDateTime;r[11]=k0.dwHighDateTime;r[12]=k1.dwLowDateTime;r[13]=k1.dwHighDateTime;
  r[14]=u0.dwLowDateTime;r[15]=u0.dwHighDateTime;r[16]=u1.dwLowDateTime;r[17]=u1.dwHighDateTime;r[18]=flags;
 }
 meta[12]=SetThreadPriority(GetCurrentThread(),oldpriority)?1:0;
 meta[12]|=SetPriorityClass(GetCurrentProcess(),oldclass)?2:0;
 if(meta[12]!=3)failures++;
seal:
 for(i=0;i<8;i++){v67_calibration_rows[i][0]=i;v67_calibration_rows[i][31]=fnv((BYTE*)v67_calibration_rows[i],124);}
}
