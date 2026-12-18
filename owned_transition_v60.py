"""Source-bound NT5 transition reads with reverse PFN and page-table ownership."""
import struct
from decode_sfc_trace_pagefile_v59 import PagedMemory
from perf_storage_objects_v59 import Memory,KERNEL
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency

class OwnedMemory(PagedMemory):
    def __init__(self,ram,cr3,pagefile,kernel_cr3,base=0x80400000,eprocess=None):
        super().__init__(ram,cr3,pagefile);self.kernel=Memory(ram,kernel_cr3);self.base=base
        source=R/'reports/performance-v57/extension/windows-recovery/kernel-source.exe';assert sha(source)==KERNEL
        pe=dependency('pefile').PE(str(source));pe.relocate_image(base)
        # MmUnlockPages: PFN number loaded from MDL; stride3*8 from this global.
        assert self.kernel.read(base+0x371db,16)==pe.get_data(0x371db,16),'Kernel PFN accessor mismatch'
        self.database=self.kernel.d(base+0x81ab0)
        if self.database<0x80000000 or self.database&4095:raise ValueError('PFN database address rejected')
        if eprocess is not None:
            if self.kernel.d(eprocess+0x18)!=cr3:raise ValueError('EPROCESS CR3 mismatch')
            directory=struct.unpack('<6I',self.kernel.read(self.database+(cr3>>12)*24,24))
            if directory[0]!=eprocess or directory[5]&0xffffff!=cr3>>12:raise ValueError('Directory PFN process ownership mismatch')

    def owner(self,va,pte,pt_frame):
        frame=pte>>12;raw=self.kernel.read(self.database+frame*24,24);fields=struct.unpack('<6I',raw)
        expected=0xc0000000+(va>>12)*4
        if fields[1]!=expected:raise ValueError('PFN reverse PTE address mismatch')
        if fields[5]&0xffffff!=pt_frame:raise ValueError('PFN page-table frame mismatch')
        table=struct.unpack('<6I',self.kernel.read(self.database+pt_frame*24,24))
        if table[1]!=0xc0300000+(va>>22)*4:raise ValueError('Page-table reverse PDE address mismatch')
        if table[5]&0xffffff!=(self.cr3&~4095)>>12:raise ValueError('Page-table owner CR3 mismatch')
        # Transition data can be on standby/modified lists with referencecount0.
        # No claim that list neighbours prove ownership; the reverse chain does.
        return dict(PFN=frame,PFN_entry=hex(self.database+frame*24),fields=[hex(x) for x in fields],PTE_VA=hex(expected),page_table_PFN=pt_frame,page_table_fields=[hex(x) for x in table],owner_CR3=hex(self.cr3))

    def read(self,va,n):
        if n<0 or va<0 or va+n>2**32:raise ValueError('Virtual bounds')
        result=bytearray()
        while n:
            amount=min(n,4096-(va&4095));pd=self.u((self.cr3&~4095)+(va>>22)*4)
            if not pd&1 or pd&128:raise ValueError('Ordinary present PDE required')
            pt_frame=pd>>12;pa=(pd&~4095)+((va>>12)&1023)*4;pte=self.u(pa)
            if pte&0xc01==0x800:
                at=(pte&~4095)+(va&4095)
                if at+amount>len(self.data):raise ValueError('Transition outside captured RAM')
                proof=self.owner(va,pte,pt_frame);result+=self.data[at:at+amount];self.used.append(dict(VA=hex(va),PTE_PA=hex(pa),PTE=hex(pte),size=amount,kind='PFN_REVERSE_CHAIN_CHECKED',ownership=proof))
            else:result+=super().read(va,amount)
            va+=amount;n-=amount
        return bytes(result)
