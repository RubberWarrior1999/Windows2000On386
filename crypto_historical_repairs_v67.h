/* Four historical following-read retries, plus real API breakpoint/step tests. */
static DWORD crypto_debug_armed,crypto_debug_tid,crypto_debug_entries,crypto_debug_steps;
static DWORD *crypto_debug_row;
static PCCERT_CONTEXT crypto_debug_context;
static LONG crypto_debug_filter(EXCEPTION_POINTERS*p){
 if(!crypto_debug_armed||GetCurrentThreadId()!=crypto_debug_tid)return EXCEPTION_CONTINUE_SEARCH;
 if(crypto_debug_armed==1){
  if(p->ContextRecord->Eip!=(DWORD)crypto+0xd56a)return EXCEPTION_CONTINUE_SEARCH;
  crypto_debug_entries++;p->ContextRecord->Dr7=0;p->ContextRecord->Dr6=0;p->ContextRecord->EFlags|=0x10100;crypto_debug_armed=2;
 }else{
  crypto_debug_steps++;
  if(crypto_debug_steps==2){
   crypto_debug_row[5]=p->ContextRecord->Eip;crypto_debug_row[6]=p->ContextRecord->Eax;crypto_debug_row[7]=p->ContextRecord->EFlags&1;
   if(p->ContextRecord->Eip!=(DWORD)crypto+(active_variant?0xd570:0xd56e))crypto_debug_row[3]++;
   p->ContextRecord->EFlags&=~0x100;crypto_debug_armed=0;
  }else p->ContextRecord->EFlags|=0x100;
 }
 return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD WINAPI crypto_debug_worker(void*unused){
 PCCERT_CONTEXT c=CertDuplicateCertificateContext(crypto_debug_context);DWORD bad=(c!=crypto_debug_context||!exact(c));
 if(c&&!CertFreeCertificateContext(c))bad++;
 return bad;
}
static void crypto_debug_case(DWORD variant){
 CONTEXT context;HANDLE thread;DWORD i,id,exitcode=0xffffffffu,wait;DWORD*r=v66_rows[28+variant];r[1]=10;
 crypto_debug_context=CertCreateCertificateContext(X509_ASN_ENCODING,certificate_bytes,sizeof(certificate_bytes));
 if(!exact(crypto_debug_context)){r[3]++;failures++;return;}
 crypto_debug_row=r;crypto_debug_entries=crypto_debug_steps=0;crypto_debug_armed=1;SetUnhandledExceptionFilter(crypto_recovery);
 thread=CreateThread(0,65536,crypto_debug_worker,0,CREATE_SUSPENDED,&id);crypto_debug_tid=id;
 if(!thread){r[3]++;goto finish;}
 for(i=0;i<sizeof(context);i++)((BYTE*)&context)[i]=0;
 context.ContextFlags=CONTEXT_DEBUG_REGISTERS;context.Dr0=(DWORD)crypto+0xd56a;context.Dr7=1;
 if(!SetThreadContext(thread,&context)||ResumeThread(thread)==0xffffffffu){r[3]++;CloseHandle(thread);goto finish;}
 wait=WaitForSingleObject(thread,120000);r[8]=wait;
 if(wait!=WAIT_OBJECT_0)ExitProcess(98); /* No rewrite with an unjoined worker. */
 if(!GetExitCodeThread(thread,&exitcode)||exitcode)r[3]++;
 r[9]=exitcode;CloseHandle(thread);r[2]=1;r[4]=crypto_debug_entries;r[10]=crypto_debug_steps;
 if(crypto_debug_entries!=1||crypto_debug_steps!=2||crypto_debug_armed)r[3]++;
finish:
 crypto_debug_armed=0;SetUnhandledExceptionFilter(0);
 if(!exact(crypto_debug_context)||!CertFreeCertificateContext(crypto_debug_context))r[3]++;
 crypto_debug_context=0;failures+=r[3];
}
static void crypto_historical_repairs(DWORD variant){
 DWORD mode;typedef void* (WINAPI *INTERNAL)(void*);INTERNAL function=(INTERNAL)((BYTE*)crypto+0xd55c);
 for(mode=1;mode<=2;mode++){
  BYTE*region=VirtualAlloc(0,8192,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);BYTE*other=VirtualAlloc(0,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);BYTE*root,*child;DWORD*r=v66_rows[24+variant*2+mode-1],old;void*result;
  r[1]=9;r[2]=mode;
  if(!region||!other){r[3]++;goto free_regions;}
  root=mode==1?region+0xfec:other;child=mode==1?other:region+4096;
  *(DWORD*)(root+0xc)=0x7fffffffu;*(BYTE**)(root+0x14)=child;child[0xc]=0;*(DWORD*)(child+0x40)=7;
  crypto_fault_row=r;crypto_repair_page=(DWORD)region+4096;crypto_repair_count=0;crypto_repair_tid=GetCurrentThreadId();crypto_repair_armed=1;SetUnhandledExceptionFilter(crypto_recovery);
  if(!VirtualProtect((void*)crypto_repair_page,4096,PAGE_NOACCESS,&crypto_repair_protect)){r[3]++;goto disarm;}
  result=function(root);
  if(!VirtualProtect((void*)crypto_repair_page,4096,crypto_repair_protect,&old))r[3]++;
  r[13]=crypto_repair_count;r[14]=*(DWORD*)(root+0xc);r[15]=*(DWORD*)(child+0x40);
  if(result!=child||r[13]!=1||r[14]!=0x80000000u||r[15]!=7||r[8]!=(DWORD)crypto+(mode==1?0xd570:0xd573))r[3]++;
disarm:
  crypto_repair_armed=0;SetUnhandledExceptionFilter(0);
free_regions:
  if(region)VirtualFree(region,0,MEM_RELEASE);if(other)VirtualFree(other,0,MEM_RELEASE);failures+=r[3];
 }
}
