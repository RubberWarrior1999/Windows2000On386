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
 static const DWORD sizes[3]={256,1024,4096};DWORD level,aa,repeat,leg,variant,index=12,oldclass,warm;int oldpriority;LARGE_INTEGER freq;DWORD*r=v67_crypto_timing[0];BYTE*root,*child;DWORD parent_count=0,*parent=0;HCERTSTORE timing_store=0;PCCERT_CONTEXT attached=0;MEMORY_BASIC_INFORMATION child_info;
 crypto_timing_context=CertCreateCertificateContext(X509_ASN_ENCODING,certificate_bytes,sizeof(certificate_bytes));
 if(!exact(crypto_timing_context)||!QueryPerformanceFrequency(&freq)){failures++;return;}
 /* Use the same legitimate memory-store ownership class exercised by the
    successful owned recovery cases. Do not relax the private-heap gate. */
 root=(BYTE*)crypto_timing_context-0x30;child=*(BYTE**)(root+0x14);
 r[27]=!((DWORD)child&3)&&crypto_owned_region(child,0x44);r[28]=(DWORD)child;
 timing_store=CertOpenStore(CERT_STORE_PROV_MEMORY,0,0,CERT_STORE_CREATE_NEW_FLAG|CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG,0);
 r[26]=(DWORD)timing_store;r[30]=CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG;
 if(!timing_store||!CertAddCertificateContextToStore(timing_store,crypto_timing_context,CERT_STORE_ADD_ALWAYS,&attached)){
  r[24]=1;r[25]=GetLastError();failures++;CertFreeCertificateContext(crypto_timing_context);crypto_timing_context=0;if(timing_store)CertCloseStore(timing_store,CERT_CLOSE_STORE_CHECK_FLAG);return;
 }
 if(!CertFreeCertificateContext(crypto_timing_context))failures++;
 crypto_timing_context=attached;r[29]=(DWORD)attached;
 root=(BYTE*)crypto_timing_context-0x30;child=*(BYTE**)(root+0x14);
 r[16]=(DWORD)root;r[17]=(DWORD)child;
 if(VirtualQuery(child,&child_info,sizeof(child_info))){r[19]=(DWORD)child_info.BaseAddress;r[20]=child_info.RegionSize;r[21]=child_info.Type;r[22]=child_info.Protect;r[23]=child_info.State;}else r[25]=GetLastError();
 if(crypto_owned_region(child,0x10))r[18]=*(DWORD*)(child+0xc);
 if(crypto_owned_region(child,0x44)&&(*(DWORD*)(child+0xc)&4))parent=(DWORD*)(child+0x40);
 r[1]=freq.LowPart;r[2]=freq.HighPart;r[3]=(DWORD)crypto;r[4]=*(DWORD*)(root+0xc);r[5]=parent?*parent:0;parent_count=r[5];
 {DWORD lo,hi;__asm__ volatile("movl %%fs:8,%0;movl %%fs:4,%1":"=r"(lo),"=r"(hi));
  r[12]=!((DWORD)root&3)&&crypto_owned_region(root,0x18);r[13]=!((DWORD)child&3)&&crypto_owned_region(child,0x44);
  r[14]=((DWORD)root+0x18<=lo||(DWORD)root>=hi);r[15]=((DWORD)child+0x44<=lo||(DWORD)child>=hi);
  if(!r[12]||!r[13]||!r[14]||!r[15]){r[24]=2;failures++;CertFreeCertificateContext(crypto_timing_context);crypto_timing_context=0;CertCloseStore(timing_store,CERT_CLOSE_STORE_CHECK_FLAG);return;}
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
 if(!CertCloseStore(timing_store,CERT_CLOSE_STORE_CHECK_FLAG)){r[24]=3;r[25]=GetLastError();failures++;}
}
