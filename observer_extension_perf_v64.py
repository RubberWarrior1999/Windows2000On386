"""Passive source-bound NT5 helper observations; no guest writes or forced reads."""
import json
from perf_storage_v59 import R

def extension():
    audit=json.loads((R/'reports/performance-v64/hot-audit.json').read_text())
    wanted=[0x53dcd,0xaf3e2,0xc05fc,0xaab4b,0xab750,0xa7e6b]
    manifest=json.loads((R/'installer-v41/ntoskrnl.exe.manifest.json').read_text())
    selected=manifest['direct_privileged_backend']['selected'];items=[]
    for site in wanted:
        p=next(x for x in selected if x['rva']==site)
        items.append(dict(site=0x80400000+site,begin=0x80400000+p['thunk_rva'],end=0x80400000+p['thunk_rva']+len(bytes.fromhex(p['thunk_bytes'])),normal=0x80400000+site+p['window_size'],prefix=bytes.fromhex(p['thunk_bytes'])[:8].hex()))
    config='static const p64_config p64_configs[6]={'+','.join('{'+','.join(hex(x[k])+'U' for k in ['site','begin','end','normal'])+'}' for x in items)+'};\n'
    guards='static const uint32_t p64_guards[10]={'+','.join(hex(0x80400000+x['RVA'])+'U' for x in audit['hot_helper']['guards'])+'};\n'
    restore=hex(0x80400000+audit['hot_helper']['restore_RVA'])+'U'
    code=r'''
/* All totals below are dispatch observations, not physical CPU timing. */
#ifdef NT4_43_MAIN
typedef struct {uint64_t entries,complete_fast,complete_fallback,censored,body_debit,completed_body_debit,negative_debits,internal_aborts,entry_jumps,entry_jump_debit,inclusive_model_ticks,ownership_unavailable;} p64_trace;
p64_trace p64_traces[6];
uint64_t p64_guard_taken[10];uint32_t p64_guard_samples[10][16];
typedef struct {uint32_t site,begin,end,normal;} p64_config;
CONFIG
GUARDS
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
 if(p64_guard>=0&&!cpu_state.abrt&&next==RESTORE){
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
'''.replace('CONFIG',config).replace('GUARDS',guards).replace('RESTORE',restore)
    return code,items

def patch(header):
    prefix='''#ifdef NT4_43_MAIN
uint64_t p64_read_reason[8],p64_ud_total,p64_ud_unattributed;
#else
extern uint64_t p64_read_reason[8],p64_ud_total,p64_ud_unattributed;
#endif
'''
    header=prefix+header
    header=header.replace('contexts[16]','contexts[128]').replace('j<16','j<128')
    old='if ((uint64_t)a+4 > ((uint64_t)mem_size<<10) || (a>=0xa0000 && a<0x100000)) return 0;'
    new='if ((uint64_t)a+4 > ((uint64_t)mem_size<<10)) {p64_read_reason[0]++;return 0;} if(a>=0xa0000&&a<0x100000){p64_read_reason[1]++;return 0;}'
    assert header.count(old)==1;header=header.replace(old,new)
    old='if (!p34_physical((dir&0xfffff000U)+((linear>>20)&0xffc),&pd) || !(pd&1) || (pd&0x80)) return 0;'
    new='if (!p34_physical((dir&0xfffff000U)+((linear>>20)&0xffc),&pd))return 0;if(!(pd&1)){p64_read_reason[2]++;return 0;}if(pd&0x80){p64_read_reason[3]++;return 0;}'
    assert header.count(old)==1;header=header.replace(old,new)
    old='if (!p34_physical((pd&0xfffff000U)+((linear>>10)&0xffc),&pt) || !(pt&1)) return 0;'
    new='if (!p34_physical((pd&0xfffff000U)+((linear>>10)&0xffc),&pt))return 0;if(!(pt&1)){p64_read_reason[4]++;return 0;}'
    assert header.count(old)==1;header=header.replace(old,new)
    old='if ((uint64_t)physical>=((uint64_t)mem_size<<10) || (physical>=0xa0000 && physical<0x100000)) return 0;'
    new='if ((uint64_t)physical>=((uint64_t)mem_size<<10)){p64_read_reason[5]++;return 0;}if(physical>=0xa0000&&physical<0x100000){p64_read_reason[6]++;return 0;}'
    assert header.count(old)==1;header=header.replace(old,new)
    old='void w63_exception_signal(int num){w63_internal_vector=num;if(num==6)nt4_ud43_signal();}'
    new='void w63_exception_signal(int num){w63_internal_vector=num;if(num==6){p64_ud_total++;nt4_ud43_signal();if(!nt4_ud43_current.row)p64_ud_unattributed++;}}'
    assert header.count(old)==1;header=header.replace(old,new)
    old='if(!(nt4_p32_retired&((1U<<22)-1)))nt4_p32_flush();'
    assert header.count(old)==1;header=header.replace(old,'/* No periodic host file IO; coherent owner snapshots retain counters. */')
    code,items=extension();header=header.replace('static uint32_t p43_pending;',code+'\nstatic uint32_t p43_pending;',1)
    return header
