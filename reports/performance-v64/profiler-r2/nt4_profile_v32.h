#ifdef NT4_43_MAIN
uint64_t p64_read_reason[8],p64_ud_total,p64_ud_unattributed;
#else
extern uint64_t p64_read_reason[8],p64_ud_total,p64_ud_unattributed;
#endif

#include <inttypes.h>
typedef struct { uint32_t cr3; uint64_t hits; } p34_context;
typedef struct { uint32_t pc,cr3,id,n; uint8_t bytes[64]; uint64_t attempts,hits,mismatch,unreadable,overflow; p34_context contexts[128]; } nt4_p32_target;
static nt4_p32_target nt4_p32_targets[4096];
static int nt4_p32_lookup[8192],nt4_p32_count,nt4_p32_initialized;
static uint64_t nt4_p32_retired,nt4_p32_epoch;
static char nt4_p32_output[2048];
static int p34_physical(uint32_t a,uint32_t *value) {
    if ((uint64_t)a+4 > ((uint64_t)mem_size<<10)) {p64_read_reason[0]++;return 0;} if(a>=0xa0000&&a<0x100000){p64_read_reason[1]++;return 0;}
    memcpy(value,ram+a,4); return 1;
}
static int p34_byte(uint32_t linear,uint32_t dir,uint8_t *value) {
    uint32_t physical=linear, pd, pt;
    if (cr0 & 0x80000000U) {
        if (!p34_physical((dir&0xfffff000U)+((linear>>20)&0xffc),&pd))return 0;if(!(pd&1)){p64_read_reason[2]++;return 0;}if(pd&0x80){p64_read_reason[3]++;return 0;}
        if (!p34_physical((pd&0xfffff000U)+((linear>>10)&0xffc),&pt))return 0;if(!(pt&1)){p64_read_reason[4]++;return 0;}
        physical=(pt&0xfffff000U)+(linear&4095);
    }
    if ((uint64_t)physical>=((uint64_t)mem_size<<10)){p64_read_reason[5]++;return 0;}if(physical>=0xa0000&&physical<0x100000){p64_read_reason[6]++;return 0;}
    *value=ram[physical]; return 1;
}
#ifdef NT4_43_MAIN
int w63_internal_vector=-1;
#else
extern int w63_internal_vector;
#endif
/* Passive bounded opcode/#UD counters. No guest memory writes or page-ins. */
typedef struct {uint32_t pc,dir,teb,cpl,kind,n,phase;uint8_t bytes[8];uint64_t attempts,uds,dispatch_cycles,returns,return_ticks,first,last;int pending;uint64_t start,negative_debits;} p43_row;
static p43_row p43_rows[8192];static int p43_hash[16384],p43_next[8192],p43_count,p43_init_done;
static uint64_t p43_dispatches,p43_epoch,p43_overflow,p43_unreadable;static char p43_path[2048];
static uint32_t p43_phase_address;
static p43_row*p43_add(uint32_t,uint32_t,uint32_t,uint32_t,uint32_t,uint8_t*,uint32_t);
typedef struct {p43_row*row;uint64_t tick;} p43_dispatch;
static void p43_fallback_here(void);
#ifdef NT4_43_MAIN
p43_dispatch nt4_ud43_current;
void(*nt4_ud43_fallback)(void);
void nt4_ud43_signal(void){p43_row*r=nt4_ud43_current.row;if(!r&&nt4_ud43_fallback){nt4_ud43_fallback();r=nt4_ud43_current.row;}if(r){r->uds++;if(!r->pending){r->pending=1;r->start=tsc;}}}
#else
extern p43_dispatch nt4_ud43_current;
extern void(*nt4_ud43_fallback)(void);
#endif
static void p43_init(void){p43_init_done=1;memset(p43_hash,0xff,sizeof(p43_hash));const char*q=getenv("W2K_UD63_PHASE");if(q)p43_phase_address=strtoul(q,NULL,16);const char*p=getenv("W2K_UD63_OUTPUT");if(p&&strlen(p)<1900)snprintf(p43_path,sizeof(p43_path),"%s.%s.jsonl",p,NT4_PROFILE_ENGINE);}
static int p43_kind(uint32_t pc,uint32_t dir,uint8_t*b,uint32_t*n){
 uint8_t x;uint32_t i=0;*n=0;
 for(;i<15;i++){if(!p34_byte(pc+i,dir,&x)){p43_unreadable++;return 0;}if(i<8)b[(*n)++]=x;
  if(x==0xf0||x==0xf2||x==0xf3||x==0x66||x==0x67||x==0x26||x==0x2e||x==0x36||x==0x3e||x==0x64||x==0x65)continue;
  if(x!=0x0f)return 0;if(!p34_byte(pc+ ++i,dir,&x)){p43_unreadable++;return 0;}if(i<8)b[(*n)++]=x;
  if(x==0xb0||x==0xb1)return 1;if(x==0xc0||x==0xc1)return 2;if(x>=0xc8&&x<=0xcf)return 3;
  if(x==0xa2)return 6;if(x==0x31)return 7;
  if(x==0xc7||x==0x01){uint8_t mod;if(!p34_byte(pc+ ++i,dir,&mod)){p43_unreadable++;return 0;}if(i<8)b[(*n)++]=mod;
    if(x==0xc7&&((mod>>3)&7)==1)return 4;if(x==0x01&&((mod>>3)&7)==7)return 5;}
  return 0;
 }return 0;
}
static p43_row*p43_add(uint32_t pc,uint32_t dir,uint32_t teb,uint32_t cpl,uint32_t kind,uint8_t*b,uint32_t n){
 uint32_t stage=0,magic=0;if(p43_phase_address){uint8_t*t=(uint8_t*)&magic;int ok=1;for(int i=0;i<4;i++)if(!p34_byte(p43_phase_address+i,dir,t+i))ok=0;if(ok&&magic==0x43a0d00d){t=(uint8_t*)&stage;for(int i=0;i<4;i++)if(!p34_byte(p43_phase_address+4+i,dir,t+i))stage=0;}}
 unsigned slot=(pc*2654435761U ^ dir ^ teb ^ kind ^ stage)&16383;
 for(int j=p43_hash[slot];j>=0;j=p43_next[j]){p43_row*r=&p43_rows[j];if(r->pc==pc&&r->dir==dir&&r->teb==teb&&r->cpl==cpl&&r->kind==kind&&r->phase==stage&&r->n==n&&!memcmp(r->bytes,b,n))return r;}
 if(p43_count==8192){p43_overflow++;return NULL;}int j=p43_count++;p43_row*r=&p43_rows[j];memset(r,0,sizeof(*r));r->pc=pc;r->dir=dir;r->teb=teb;r->cpl=cpl;r->kind=kind;r->phase=stage;r->n=n;memcpy(r->bytes,b,n);p43_next[j]=p43_hash[slot];p43_hash[slot]=j;return r;
}

/* All totals below are dispatch observations, not physical CPU timing. */
#ifdef NT4_43_MAIN
typedef struct {uint64_t entries,complete_fast,complete_fallback,censored,body_debit,completed_body_debit,negative_debits,internal_aborts,entry_jumps,entry_jump_debit,inclusive_model_ticks,ownership_unavailable;} p64_trace;
p64_trace p64_traces[6];
uint64_t p64_guard_taken[10];uint32_t p64_guard_samples[10][16];
typedef struct {uint32_t site,begin,end,normal;} p64_config;
static const p64_config p64_configs[6]={{0x80453dcdU,0x806d7d10U,0x806d7e1fU,0x80453dd3U},{0x804af3e2U,0x80748b80U,0x80748c9fU,0x804af3e7U},{0x804c05fcU,0x80749120U,0x8074923fU,0x804c0601U},{0x804aab4bU,0x807473e0U,0x807474ffU,0x804aab50U},{0x804ab750U,0x80747aa0U,0x80747bbfU,0x804ab755U},{0x804a7e6bU,0x80745e80U,0x80745f9fU,0x804a7e70U}};

static const uint32_t p64_guards[10]={0x806d7d28U,0x806d7d3eU,0x806d7d52U,0x806d7d66U,0x806d7d83U,0x806d7d92U,0x806d7db0U,0x806d7dbfU,0x806d7dcbU,0x806d7dd9U};

typedef struct {uint32_t thread,dir,index,active;uint64_t debit,start;} p64_frame;
static p64_frame p64_frames[64];
static int p64_current=-1,p64_entry=-1,p64_guard=-1,p64_current_range=-1;
static uint32_t p64_pc,p64_dir,p64_registers[8];
static int p64_word(uint32_t va,uint32_t dir,uint32_t *out){uint8_t*b=(uint8_t*)out;for(int i=0;i<4;i++)if(!p34_byte(va+i,dir,b+i))return 0;return 1;}
static uint32_t p64_owner(uint32_t dir){uint32_t value=0;if(!p64_word(0xffdff124U,dir,&value))return 0;return value;}
void p64_before(uint32_t pc,uint32_t dir){
 p64_current=p64_entry=p64_guard=p64_current_range=-1;p64_pc=pc;p64_dir=dir;
 /* Two envelope tests avoid scanning the small hot set on unrelated code. */
 if(pc>=0x80453dcdU&&pc<=0x804c05fcU)for(int i=0;i<6;i++)if(pc==p64_configs[i].site){uint8_t op;if(p34_byte(pc,dir,&op)&&op==0xe9)p64_entry=i;break;}
 if(pc<0x806d0000U||pc>=0x80800000U)return;
 int index=-1;for(int i=0;i<6;i++)if(pc>=p64_configs[i].begin&&pc<p64_configs[i].end){index=i;break;}
 if(index<0)return;p64_current_range=index;
 uint32_t owner=p64_owner(dir);if(!owner){p64_traces[index].ownership_unavailable++;return;}
 int frame=-1,empty=-1;for(int i=0;i<64;i++){if(p64_frames[i].active&&p64_frames[i].thread==owner&&p64_frames[i].dir==dir&&p64_frames[i].index==(uint32_t)index)frame=i;if(!p64_frames[i].active&&empty<0)empty=i;}
 if(pc==p64_configs[index].begin){
  p64_traces[index].entries++;
  if(frame>=0){p64_traces[index].censored++;p64_frames[frame].active=0;empty=frame;}
  if(empty<0){p64_traces[index].censored++;return;}
  frame=empty;p64_frames[frame]=(p64_frame){owner,dir,(uint32_t)index,1,0,tsc};
 }
 if(frame>=0)p64_current=frame;
 if(index==0)for(int i=0;i<10;i++)if(pc==p64_guards[i]){
  p64_guard=i;p64_registers[0]=EAX;p64_registers[1]=ECX;p64_registers[2]=EDX;p64_registers[3]=EBX;p64_registers[4]=ESP;p64_registers[5]=EBP;p64_registers[6]=ESI;p64_registers[7]=EDI;break;
 }
}
void p64_after(int debit){
 uint32_t next=cs+cpu_state.pc;
 if(p64_entry>=0&&!cpu_state.abrt&&next==p64_configs[p64_entry].begin){p64_traces[p64_entry].entry_jumps++;if(debit>=0)p64_traces[p64_entry].entry_jump_debit+=(uint64_t)debit;}
 if(p64_guard>=0&&!cpu_state.abrt&&next==0x806d7dfdU){
  int g=p64_guard;
  if(!p64_guard_taken[g]){
   for(int i=0;i<8;i++)p64_guard_samples[g][i]=p64_registers[i];
   p64_guard_samples[g][8]=p64_dir;p64_guard_samples[g][9]=p64_pc;
   for(int i=0;i<6;i++){uint32_t value=0;if(p64_word(p64_registers[5]+i*4+16,p64_dir,&value))p64_guard_samples[g][10+i]=value;}
  }
  p64_guard_taken[g]++;
 }
 if(p64_current>=0){
  p64_frame*f=&p64_frames[p64_current];p64_trace*t=&p64_traces[f->index];
  if(debit<0)t->negative_debits++;else{f->debit+=(uint64_t)debit;t->body_debit+=(uint64_t)debit;}
  if(cpu_state.abrt)t->internal_aborts++;
  if(!cpu_state.abrt&&(next==p64_configs[f->index].site||next==p64_configs[f->index].normal)){
   if(next==p64_configs[f->index].site)t->complete_fallback++;else t->complete_fast++;
   t->completed_body_debit+=f->debit;t->inclusive_model_ticks+=tsc-f->start;f->active=0;
  }
 }
}
#else
extern void p64_before(uint32_t,uint32_t);extern void p64_after(int);
#endif

static uint32_t p43_pending;
static uint32_t p43_last_cpl=~0U,p43_last_dir,p43_last_teb;
static void p43_fallback_here(void){if(!*p43_path)return;uint8_t b[8];uint32_t n=0;for(;n<8;n++)if(!p34_byte(cs+cpu_state.oldpc+n,cr3,b+n))break;p43_row*r=p43_add(cs+cpu_state.oldpc,cr3,cpu_state.seg_fs.base,CS&3,99,b,n);if(r){r->attempts++;if(r->attempts==1)r->first=tsc;r->last=tsc;nt4_ud43_current.row=r;}}
static void p43_before(uint32_t pc,uint32_t dir,uint32_t opcode){
 w63_internal_vector=-1;if(!p43_init_done)p43_init();nt4_ud43_fallback=p43_fallback_here;nt4_ud43_current.row=NULL;if(!*p43_path)return;p43_dispatches++;
 uint32_t cpl=CS&3,teb=cpu_state.seg_fs.base;
 int context_changed=cpl!=p43_last_cpl||dir!=p43_last_dir||teb!=p43_last_teb;
 p43_last_cpl=cpl;p43_last_dir=dir;p43_last_teb=teb;
 /* Scan pending returns only on CPL3 entry; the flag is recomputed lazily. */
 if(cpl==3&&p43_pending&&context_changed){uint32_t left=0;for(int j=0;j<p43_count;j++){p43_row*r=&p43_rows[j];if(!r->pending||r->cpl!=3)continue;if(r->dir==dir&&r->teb==teb){r->returns++;r->return_ticks+=tsc-r->start;r->pending=0;}else left++;}p43_pending=left;}
 uint8_t op=opcode&255;if(op!=0x0f&&op!=0xf0&&op!=0xf2&&op!=0xf3&&op!=0x66&&op!=0x67&&op!=0x26&&op!=0x2e&&op!=0x36&&op!=0x3e&&op!=0x64&&op!=0x65)return;
 uint8_t bytes[8];uint32_t n,kind=p43_kind(pc,dir,bytes,&n);if(!kind)return;
 p43_row*r=p43_add(pc,dir,teb,cpl,kind,bytes,n);if(!r)return;r->attempts++;if(r->attempts==1)r->first=tsc;r->last=tsc;nt4_ud43_current.row=r;nt4_ud43_current.tick=tsc;
}
static void p43_after(int debit){p43_row*r=nt4_ud43_current.row;if(r){if(debit>=0)r->dispatch_cycles+=debit;else r->negative_debits++;if(r->pending&&r->cpl==3)p43_pending=1;}nt4_ud43_current.row=NULL;}
static void p43_flush(void){if(!*p43_path)return;FILE*f=fopen(p43_path,"ab");if(!f)return;uint64_t ep=++p43_epoch;fprintf(f,"{\"version\":43,\"epoch\":%" PRIu64 ",\"dispatches\":%" PRIu64 ",\"overflow\":%" PRIu64 ",\"unreadable\":%" PRIu64 ",\"rows\":[",ep,p43_dispatches,p43_overflow,p43_unreadable);
 for(int j=0;j<p43_count;j++){p43_row*r=&p43_rows[j];fprintf(f,"%s{\"pc\":%u,\"cr3\":%u,\"teb\":%u,\"cpl\":%u,\"kind\":%u,\"phase\":%u,\"bytes\":\"",j?",":"",r->pc,r->dir,r->teb,r->cpl,r->kind,r->phase);for(uint32_t n=0;n<r->n;n++)fprintf(f,"%02x",r->bytes[n]);fprintf(f,"\",\"attempts\":%" PRIu64 ",\"UD\":%" PRIu64 ",\"opcode_debit\":%" PRIu64 ",\"user_returns\":%" PRIu64 ",\"inclusive_return_ticks\":%" PRIu64 ",\"first\":%" PRIu64 ",\"last\":%" PRIu64 ",\"pending\":%u}",r->attempts,r->uds,r->dispatch_cycles,r->returns,r->return_ticks,r->first,r->last,r->pending);}
 fprintf(f,"],\"end_epoch\":%" PRIu64 "}\n",ep);fclose(f);}

#ifdef NT4_43_MAIN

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

void w63_exception_signal(int num){w63_internal_vector=num;if(num==6){p64_ud_total++;p64_caller_signal();nt4_ud43_signal();if(!nt4_ud43_current.row)p64_ud_unattributed++;}}
#endif

static void nt4_p32_init(void) {
    const char *cfg=getenv("W2K_PROFILE_V63_CFG");nt4_p32_initialized=1;
    if (!cfg || strlen(cfg)>1900) return;
    FILE *f=fopen(cfg,"rb");if (!f) return;
    memset(nt4_p32_lookup,0xff,sizeof(nt4_p32_lookup));
    while (nt4_p32_count<4096) {
        unsigned pc,cr3_filter,id;char bytes[129];
        if (fscanf(f,"%x %x %x %128s",&pc,&cr3_filter,&id,bytes)!=4) break;
        size_t n=strlen(bytes);if (!n || (n&1) || n>128) break;
        nt4_p32_target *t=&nt4_p32_targets[nt4_p32_count];t->pc=pc;t->cr3=cr3_filter;t->id=id;t->n=(uint32_t)(n/2);
        for (unsigned j=0;j<t->n;++j) {unsigned byte=0;if (sscanf(bytes+2*j,"%2x",&byte)!=1) {fclose(f);return;} t->bytes[j]=(uint8_t)byte;}
        int slot=(pc*2654435761U)&8191;while(nt4_p32_lookup[slot]>=0)slot=(slot+1)&8191;nt4_p32_lookup[slot]=nt4_p32_count++;
    }
    fclose(f);snprintf(nt4_p32_output,sizeof(nt4_p32_output),"%s.%s.jsonl",cfg,NT4_PROFILE_ENGINE);
}
static void nt4_p32_flush(void) {
 p43_flush();
    FILE *f=fopen(nt4_p32_output,"ab");if (!f)return;uint64_t epoch=++nt4_p32_epoch;
    fprintf(f,"{\"version\":34,\"engine\":\"%s\",\"epoch\":%" PRIu64 ",\"dispatch_prefix\":%" PRIu64 ",\"targets\":[",NT4_PROFILE_ENGINE,epoch,nt4_p32_retired);
    for(int i=0;i<nt4_p32_count;++i) {
        nt4_p32_target *t=&nt4_p32_targets[i];fprintf(f,"%s[%u,%u,%u,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",[",i?",":"",t->id,t->pc,t->cr3,t->attempts,t->hits,t->mismatch,t->unreadable);
        int emitted=0;for(int j=0;j<128;++j)if(t->contexts[j].hits) {fprintf(f,"%s[%u,%" PRIu64 "]",emitted?",":"",t->contexts[j].cr3,t->contexts[j].hits);emitted++;}
        fprintf(f,"],%" PRIu64 "]",t->overflow);
    }
    fprintf(f,"],\"end_epoch\":%" PRIu64 "}\n",epoch);fclose(f);
}
static inline void nt4_p32_retire(uint32_t pc,uint32_t before_cr3) {
    if(!nt4_p32_initialized)nt4_p32_init();if(!nt4_p32_count)return;nt4_p32_retired++;
    int slot=(pc*2654435761U)&8191;
    while(nt4_p32_lookup[slot]>=0) {
        nt4_p32_target *t=&nt4_p32_targets[nt4_p32_lookup[slot]];
        if(t->pc==pc && (!t->cr3 || t->cr3==before_cr3)) {
            t->attempts++;int valid=1;
            for(unsigned j=0;j<t->n;++j) {uint8_t actual;if(!p34_byte(pc+j,before_cr3,&actual)) {t->unreadable++;valid=0;break;}if(actual!=t->bytes[j]) {t->mismatch++;valid=0;break;}}
            if(valid) {t->hits++;int found=0;for(int j=0;j<128;++j)if(!t->contexts[j].hits || t->contexts[j].cr3==before_cr3) {t->contexts[j].cr3=before_cr3;t->contexts[j].hits++;found=1;break;}if(!found)t->overflow++;}
        }
        slot=(slot+1)&8191;
    }
    /* No periodic host file IO; coherent owner snapshots retain counters. */
}
