/* Composite public operation: duplicate then release a held real certificate. */
DWORD v67_crypto_timing[48][32];
static PCCERT_CONTEXT crypto_timing_context;
static volatile DWORD crypto_timing_sink;
static DWORD crypto_pin_image(HMODULE module,DWORD size){
 DWORD at=(DWORD)module,end=at+size,pinned=0;MEMORY_BASIC_INFORMATION m;
 while(at<end){DWORD next;
  if(!VirtualQuery((void*)at,&m,sizeof(m)))return 0;
  next=(DWORD)m.BaseAddress+m.RegionSize;if(next<=at)return 0;if(next>end)next=end;
  if(m.State==MEM_COMMIT&&!(m.Protect&(PAGE_NOACCESS|PAGE_GUARD))){if(!VirtualLock((void*)at,next-at))return 0;pinned+=next-at;}
  at=next;
 }
 return pinned;
}
static DWORD crypto_timed_pairs(DWORD n,DWORD*r,DWORD at){
 LARGE_INTEGER a,b;DWORD i,sum=0;PCCERT_CONTEXT c;
 QueryPerformanceCounter(&a);
 for(i=0;i<n;i++){c=CertDuplicateCertificateContext(crypto_timing_context);sum+=(c==crypto_timing_context);sum+=!!CertFreeCertificateContext(c);}
 QueryPerformanceCounter(&b);crypto_timing_sink=sum;r[at]=a.LowPart;r[at+1]=a.HighPart;r[at+2]=b.LowPart;r[at+3]=b.HighPart;r[at+4]=sum;
 return b.LowPart-a.LowPart;
}
static void crypto_public_timing(void){
 static const DWORD sizes[3]={256,1024,4096};DWORD level,aa,repeat,leg,variant,index=12,oldclass,warm;int oldpriority;LARGE_INTEGER freq;DWORD*r=v67_crypto_timing[0];BYTE*root,*child;DWORD parent_count=0,*parent=0;
 crypto_timing_context=CertCreateCertificateContext(X509_ASN_ENCODING,certificate_bytes,sizeof(certificate_bytes));
 if(!exact(crypto_timing_context)||!QueryPerformanceFrequency(&freq)){failures++;return;}
 root=(BYTE*)crypto_timing_context-0x30;child=*(BYTE**)(root+0x14);
 if(crypto_owned_region(child,0x44)&&(*(DWORD*)(child+0xc)&4))parent=(DWORD*)(child+0x40);
 r[1]=freq.LowPart;r[2]=freq.HighPart;r[3]=(DWORD)crypto;r[4]=*(DWORD*)(root+0xc);r[5]=parent?*parent:0;parent_count=r[5];
 {DWORD lo,hi;__asm__ volatile("movl %%fs:8,%0;movl %%fs:4,%1":"=r"(lo),"=r"(hi));
  r[12]=!((DWORD)root&3)&&crypto_owned_region(root,0x18);r[13]=!((DWORD)child&3)&&crypto_owned_region(child,0x44);
  r[14]=((DWORD)root+0x18<=lo||(DWORD)root>=hi);r[15]=((DWORD)child+0x44<=lo||(DWORD)child>=hi);
  if(!r[12]||!r[13]||!r[14]||!r[15]){failures++;CertFreeCertificateContext(crypto_timing_context);crypto_timing_context=0;return;}
 }
 /* Commit and pin only this consumer's code/data and the two critical DLLs. */
 template(0);
 {IMAGE_DOS_HEADER*d=(IMAGE_DOS_HEADER*)crypto;IMAGE_NT_HEADERS32*n=(IMAGE_NT_HEADERS32*)((BYTE*)crypto+d->e_lfanew);HMODULE k=GetModuleHandleA("kernel32.dll");IMAGE_DOS_HEADER*kd=(IMAGE_DOS_HEADER*)k;IMAGE_NT_HEADERS32*kn=(IMAGE_NT_HEADERS32*)((BYTE*)k+kd->e_lfanew);
  r[6]=SetProcessWorkingSetSize(GetCurrentProcess(),3<<20,6<<20);r[7]=crypto_pin_image(crypto,n->OptionalHeader.SizeOfImage);r[8]=crypto_pin_image(k,kn->OptionalHeader.SizeOfImage);r[9]=VirtualLock(v67_crypto_timing,sizeof(v67_crypto_timing));
 }
 if(!r[6]||!r[7]||!r[8]||!r[9]){failures++;goto finish;}
 oldclass=GetPriorityClass(GetCurrentProcess());oldpriority=GetThreadPriority(GetCurrentThread());
 if(!SetPriorityClass(GetCurrentProcess(),HIGH_PRIORITY_CLASS)||!SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_HIGHEST))failures++;
 for(level=0;level<3;level++)for(aa=0;aa<2;aa++)for(repeat=0;repeat<6;repeat++){
  DWORD*t=v67_crypto_timing[index++];t[1]=6;t[2]=sizes[level];t[3]=aa;t[4]=repeat&1;
  for(leg=0;leg<4;leg++){
   PCCERT_CONTEXT c;variant=(leg==1||leg==2)^(repeat&1);if(aa)variant=0;
   if(!template(variant)){failures++;goto restore_priority;}
   for(warm=0;warm<32;warm++){c=CertDuplicateCertificateContext(crypto_timing_context);CertFreeCertificateContext(c);}
   t[6+leg]=crypto_timed_pairs(sizes[level],t,10+leg*5);
   if(t[14+leg*5]!=2*sizes[level])failures++;
  }
 }
restore_priority:
 SetThreadPriority(GetCurrentThread(),oldpriority);SetPriorityClass(GetCurrentProcess(),oldclass);
finish:
 template(1);r[10]=*(DWORD*)(root+0xc);r[11]=parent?*parent:0;
 if(r[10]!=r[4]||(parent&&r[11]!=parent_count)||!exact(crypto_timing_context))failures++;
 if(!CertFreeCertificateContext(crypto_timing_context))failures++;crypto_timing_context=0;
}
