"""Bounded direct callers at actual Ring3 #UD entry, before trap stack changes."""
from observer_extension_perf_v64 import patch as prior_patch

EXTRA=r'''
#ifdef NT4_43_MAIN
typedef struct {uint64_t pc,dir,fs,caller,hits,first,last,esp,operand,kind;} p64_caller;
p64_caller p64_callers[4096];uint32_t p64_caller_count;
uint64_t p64_caller_overflow,p64_caller_unreadable;
static uint32_t p64_caller_hash[8192];
static void p64_caller_signal(void){
 uint32_t pc=cs+cpu_state.oldpc;if((CS&3)!=3||(pc!=0x7c57b5caU&&pc!=0x7c57b5deU))return;
 uint32_t caller=0;if(!p64_word(ESP,cr3,&caller))p64_caller_unreadable++;
 uint32_t fs=cpu_state.seg_fs.base,slot=(pc*2654435761U^cr3^fs^caller)&8191U;
 while(p64_caller_hash[slot]){p64_caller*r=&p64_callers[p64_caller_hash[slot]-1];if(r->pc==pc&&r->dir==cr3&&r->fs==fs&&r->caller==caller){r->hits++;r->last=tsc;return;}slot=(slot+1)&8191;}
 if(p64_caller_count==4096){p64_caller_overflow++;return;}
 p64_caller*r=&p64_callers[p64_caller_count];p64_caller_hash[slot]=++p64_caller_count;
 *r=(p64_caller){pc,cr3,fs,caller,1,tsc,tsc,ESP,ECX,pc==0x7c57b5caU?1:2};
}
#endif
'''

def patch(header):
    header=prior_patch(header)
    needle='void w63_exception_signal(int num){w63_internal_vector=num;if(num==6){p64_ud_total++;'
    assert header.count(needle)==1
    header=header.replace(needle,EXTRA+'\n'+needle.replace('p64_ud_total++;','p64_ud_total++;p64_caller_signal();'))
    return header
