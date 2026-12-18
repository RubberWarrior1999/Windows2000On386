#include <stdint.h>
#include <stddef.h>
#include "C:/Users/user/Downloads/86box-eisa-master-local/source/src/cpu/cpu_table.h"
_Static_assert(sizeof(void*)==8,"ptr");
_Static_assert(offsetof(CPU,rspeed)==24,"speed");
_Static_assert(offsetof(CPU,multi)==32,"multi");
_Static_assert(offsetof(cpu_family_t,internal_name)==24,"name");

typedef struct {uint32_t pc,dir,teb,cpl,kind,n,phase;uint8_t bytes[8];uint64_t attempts,uds,dispatch_cycles,returns,return_ticks,first,last;int pending;uint64_t start,negative_debits;} p43_row;
_Static_assert(sizeof(p43_row)==120,"row ABI");
_Static_assert(offsetof(p43_row,negative_debits)==112,"unknown ABI");
