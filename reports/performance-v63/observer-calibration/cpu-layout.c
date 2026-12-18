#include <stdint.h>
#include <stddef.h>
#include "C:/Users/user/Downloads/86box-eisa-master-local/source/src/cpu/cpu_table.h"
_Static_assert(sizeof(void*)==8,"ptr");
_Static_assert(offsetof(CPU,rspeed)==24,"speed");
_Static_assert(offsetof(CPU,multi)==32,"multi");
_Static_assert(offsetof(cpu_family_t,internal_name)==24,"name");
