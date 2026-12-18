"""Use the known NT4 Am386 board/NVR solely for the stopped recovery copy."""
from recover_windows_v57x import VM,O,NT4
import shutil
def main():
    original=(VM/'86box.cfg').read_text();backup=O/'486sp3g-config.snapshot'
    if not backup.exists():backup.write_text(original)
    cfg=original.replace('cpu_family = i486dx2','cpu_family = am386dx').replace('cpu_multi = 2','cpu_multi = 1').replace('cpu_speed = 66666666','cpu_speed = 40000000').replace('fpu_type = internal','fpu_type = 387').replace('machine = 486sp3g','machine = asus386')
    (VM/'86box.cfg').write_text(cfg)
    source=NT4/'vm/arith-v23-v25bool386/nvr/asus386.nvr';shutil.copyfile(source,VM/'nvr/asus386.nvr')
    print('RECOVERY USING KNOWN ASUS386 NVR',source.read_bytes().hex(),flush=True)
if __name__=='__main__':main()
