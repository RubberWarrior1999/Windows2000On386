"""Identify the image covering a sampled shutdown PC in retained owned RAM."""
import gzip,struct
from v66_common import *
from fat_paths_v66 import FATPaths

def main():
    label='v66-native-batch-r1';snapshot=R/'reports'/label/'guest-ram.bin.gz';ram=gzip.decompress(snapshot.read_bytes());assert len(ram)==32<<20;result=read(R/'reports'/label/'result.json');cr3=int(result['CR3'],16);sample=read(O/'boot/native-batch-r1-reboot/VGA.json');pc=int(sample['candidate_legacy_CPU']['EIP'],16)
    u=lambda at:struct.unpack_from('<I',ram,at)[0]
    def vr(va,n):
        out=bytearray()
        while n:
            pd=u(cr3+(va>>22)*4)
            if not pd&1:raise ValueError('PDE not present')
            if pd&128:physical=(pd&0xffc00000)+(va&0x3fffff)
            else:
                pt=u((pd&0xfffff000)+((va>>12)&1023)*4)
                if not pt&1:raise ValueError('PTE not present')
                physical=(pt&0xfffff000)+(va&4095)
            take=min(n,4096-(va&4095));piece=ram[physical:physical+take];assert len(piece)==take;out+=piece;va+=take;n-=take
        return bytes(out)
    candidates=[]
    for base in range(pc&~4095,max(0x80000000,(pc&~4095)-(4<<20)),-4096):
        try:
            header=vr(base,4096)
            if header[:2]!=b'MZ':continue
            pe=struct.unpack_from('<I',header,60)[0]
            if pe>3500 or header[pe:pe+4]!=b'PE\0\0':continue
            opt=pe+24;size=struct.unpack_from('<I',header,opt+56)[0]
            if not base<=pc<base+size:continue
            name=None;pdbs=[];exports=struct.unpack_from('<II',header,opt+96)
            if exports[0]:nameva=struct.unpack_from('<I',vr(base+exports[0],40),12)[0];name=vr(base+nameva,256).split(b'\0')[0].decode('ascii',errors='replace')
            debug=struct.unpack_from('<II',header,opt+96+6*8)
            if debug[0] and debug[1]<=4096:
                entries=vr(base+debug[0],debug[1])
                for at in range(0,len(entries)-27,28):
                    kind,length,rva=struct.unpack_from('<III',entries,at+12)
                    if kind==2 and 16<=length<4096:
                        codeview=vr(base+rva,length);skip=24 if codeview[:4]==b'RSDS' else 16 if codeview[:4]==b'NB10' else 0
                        if skip:pdbs.append(codeview[skip:].split(b'\0')[0].decode('ascii',errors='replace'))
            candidates.append(dict(base=hex(base),size=size,timestamp=struct.unpack_from('<I',header,pe+8)[0],export_name=name,PDB_paths=pdbs,PC_RVA=hex(pc-base),PC_bytes=vr(pc,64).hex()))
        except (ValueError,AssertionError,IndexError,struct.error):continue
    cs=dependency('capstone');decoder=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32)
    for row in candidates:row['PC_listing']=[hex(i.address)+' '+i.mnemonic+' '+i.op_str for i in decoder.disasm(bytes.fromhex(row['PC_bytes']),pc)]
    save('boot/sampled-kernel-PC-identification.json',dict(snapshot=str(snapshot),snapshot_SHA256=sha(snapshot),sampled_PC=hex(pc),sample_evidence='boot/native-batch-r1-reboot/VGA.json',CR3=hex(cr3),candidates=candidates,qualification='CPU sample and later stoppedRAM are separate instants; an image match is diagnostic only, not proof of the blocking thread or a completed hardware reset. No kernel patch or integration certificate.'))
    print('Sampled kernel PC candidates',candidates,flush=True)

if __name__=='__main__':main()
