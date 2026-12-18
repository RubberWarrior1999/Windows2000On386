/* Consumer-owned certificate contexts, bounded discovery, exact retry logs. */
static DWORD crypto_repair_page,crypto_repair_protect,crypto_repair_armed,crypto_repair_count,crypto_repair_tid;
static DWORD *crypto_fault_row;
static LONG crypto_debug_filter(EXCEPTION_POINTERS*p);
static LONG WINAPI crypto_recovery(EXCEPTION_POINTERS*p){
 if(p->ExceptionRecord->ExceptionCode==EXCEPTION_SINGLE_STEP)return crypto_debug_filter(p);
 DWORD old,pc=p->ContextRecord->Eip;BYTE *increment=(BYTE*)GetProcAddress(GetModuleHandleA("kernel32.dll"),"InterlockedIncrement");
 BOOL owned=(pc>=(DWORD)crypto+0xd55c&&pc<(DWORD)crypto+0xd582)||(pc>=(DWORD)crypto+0x13577&&pc<(DWORD)crypto+0x13584)||(pc>=(DWORD)increment&&pc<(DWORD)increment+64);
 if(!crypto_repair_armed||GetCurrentThreadId()!=crypto_repair_tid||!owned||p->ExceptionRecord->ExceptionCode!=EXCEPTION_ACCESS_VIOLATION||p->ExceptionRecord->NumberParameters<2||(p->ExceptionRecord->ExceptionInformation[1]&~4095u)!=crypto_repair_page)return EXCEPTION_CONTINUE_SEARCH;
 crypto_repair_count++;if(crypto_repair_count!=1)return EXCEPTION_CONTINUE_SEARCH;
 crypto_fault_row[8]=pc;crypto_fault_row[9]=p->ContextRecord->Eax;crypto_fault_row[10]=p->ContextRecord->EFlags;crypto_fault_row[11]=p->ExceptionRecord->ExceptionInformation[0];crypto_fault_row[12]=p->ExceptionRecord->ExceptionInformation[1];
 if(!VirtualProtect((void*)crypto_repair_page,4096,crypto_repair_protect,&old))return EXCEPTION_CONTINUE_SEARCH;
 return EXCEPTION_CONTINUE_EXECUTION;
}
static BOOL crypto_owned_region(BYTE*p,DWORD bytes){
 MEMORY_BASIC_INFORMATION m;DWORD protect;
 if(!p||!VirtualQuery(p,&m,sizeof(m))||m.State!=MEM_COMMIT||m.Type!=MEM_PRIVATE||(DWORD)p<(DWORD)m.BaseAddress||(DWORD)p+bytes<(DWORD)p||(DWORD)p+bytes>(DWORD)m.BaseAddress+m.RegionSize)return FALSE;
 if(m.Protect&(PAGE_GUARD|PAGE_NOCACHE|PAGE_WRITECOMBINE))return FALSE;
 protect=m.Protect&255;return protect==PAGE_READWRITE||protect==PAGE_WRITECOPY;
}
static void crypto_parent_lifetime(DWORD variant){
 DWORD i;DWORD*r=v66_rows[7+variant*8];r[1]=7;
 for(i=0;i<8;i++){
  DWORD flags=CERT_STORE_CREATE_NEW_FLAG|((i&1)?CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG:0);
  HCERTSTORE store=CertOpenStore(CERT_STORE_PROV_MEMORY,0,0,flags,0);PCCERT_CONTEXT context=0,held=0;
  if(!store){r[3]++;continue;}
  if(!CertAddEncodedCertificateToStore(store,X509_ASN_ENCODING,certificate_bytes,sizeof(certificate_bytes),CERT_STORE_ADD_ALWAYS,&context)){r[3]++;CertCloseStore(store,0);continue;}
  held=CertDuplicateCertificateContext(context);if(held!=context)r[3]++;
  if(!CertFreeCertificateContext(context))r[3]++;
  if(!CertCloseStore(store,0))r[3]++;
  if(!exact(held))r[3]++;
  if(held&&!CertFreeCertificateContext(held))r[3]++;r[2]++;r[(i&1)?5:4]++;
 }
 failures+=r[3];
}
static void crypto_retry_cases(DWORD variant){
 PCCERT_CONTEXT contexts[128],chosen=0,child_chosen=0,duplicate;DWORD i,test,old,before,child_before=0;BYTE *root,*child=0;DWORD *counter,*parent=0;HCERTSTORE recovery_store;
 recovery_store=CertOpenStore(CERT_STORE_PROV_MEMORY,0,0,CERT_STORE_CREATE_NEW_FLAG|CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG,0);
 if(!recovery_store)v66_rows[0][26+variant]=GetLastError();
 for(i=0;i<128;i++){
  contexts[i]=CertCreateCertificateContext(X509_ASN_ENCODING,certificate_bytes,sizeof(certificate_bytes));
  if(contexts[i]&&recovery_store){PCCERT_CONTEXT attached=0;if(CertAddCertificateContextToStore(recovery_store,contexts[i],CERT_STORE_ADD_ALWAYS,&attached)){CertFreeCertificateContext(contexts[i]);contexts[i]=attached;}else{v66_rows[0][28+variant]++;failures++;}}
  if(!exact(contexts[i]))continue;root=(BYTE*)contexts[i]-0x30;
  if(((DWORD)root&3)||!crypto_owned_region(root,0x18))continue;
  child=*(BYTE**)(root+0x14);
  if(((DWORD)child&3)||!crypto_owned_region(child,0x44))continue;
  if(!chosen)chosen=contexts[i];
  if((*(DWORD*)(child+0xc)&4)&&((DWORD)root&~4095u)!=((DWORD)child&~4095u)&&(((DWORD)root+0xc)&~4095u)==((DWORD)root&~4095u))child_chosen=contexts[i];
 }
 SetUnhandledExceptionFilter(crypto_recovery);
 for(test=0;test<4;test++){
  DWORD*r=v66_rows[16+variant*4+test];r[1]=8;r[2]=test;
  PCCERT_CONTEXT context=test>=2?child_chosen:chosen;
  if(!context){r[30]=1;continue;} /* Explicit unsupported ownership/layout case. */
  root=(BYTE*)context-0x30;counter=(DWORD*)(root+0xc);child=*(BYTE**)(root+0x14);
  parent=crypto_owned_region(child,0x44)&&(*(DWORD*)(child+0xc)&4)?(DWORD*)(child+0x40):0;
  before=*counter;if(parent)child_before=*parent;
  crypto_repair_page=(test>=2?(DWORD)parent:(DWORD)counter)&~4095u;
  r[4]=(DWORD)counter;r[5]=(DWORD)parent;r[6]=before;r[7]=child_before;
  crypto_fault_row=r;crypto_repair_count=0;crypto_repair_tid=GetCurrentThreadId();crypto_repair_armed=1;
  if(!VirtualProtect((void*)crypto_repair_page,4096,(test&1)?PAGE_NOACCESS:PAGE_READONLY,&crypto_repair_protect)){crypto_repair_armed=0;r[3]++;failures++;continue;}
  duplicate=CertDuplicateCertificateContext(context);
  if(!VirtualProtect((void*)crypto_repair_page,4096,crypto_repair_protect,&old))r[3]++;
  crypto_repair_armed=0;r[13]=crypto_repair_count;r[14]=*counter;r[15]=parent?*parent:0;
  if(duplicate!=context||!exact(duplicate)||crypto_repair_count!=1||*counter!=before+1||(parent&&*parent!=child_before+1))r[3]++;
  if(duplicate&&!CertFreeCertificateContext(duplicate))r[3]++;
  r[16]=*counter;r[17]=parent?*parent:0;
  if(*counter!=before||(parent&&*parent!=child_before))r[3]++;
  failures+=r[3];
 }
 SetUnhandledExceptionFilter(0);
 for(i=0;i<128;i++)if(contexts[i]&&!CertFreeCertificateContext(contexts[i]))failures++;
 if(recovery_store&&!CertCloseStore(recovery_store,CERT_CLOSE_STORE_CHECK_FLAG)){v66_rows[0][30]=GetLastError();failures++;}
}
