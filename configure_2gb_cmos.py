from pathlib import Path
import shutil,struct,json
R=Path(__file__).resolve().parent;path=R/'vm/windows2000-386-v4/nvr/asus386.nvr';backup=path.with_name('asus386.before-2gb.nvr')
b=bytearray(path.read_bytes());assert len(b)==128 and int.from_bytes(b[0x2e:0x30],'big')==sum(b[0x10:0x2e])&0xffff
assert not backup.exists();shutil.copy2(path,backup)
assert b[0x12]>>4==1
b[0x12]=(b[0x12]&0xf0)|15;b[0x1a]=47
struct.pack_into('<H',b,0x24,4390);b[0x26]=16;struct.pack_into('<H',b,0x27,0xffff);b[0x29]=8;struct.pack_into('<H',b,0x2a,4389);b[0x2c]=63
b[0x2e:0x30]=(sum(b[0x10:0x2e])&0xffff).to_bytes(2,'big');path.write_bytes(b)
assert int.from_bytes(b[0x2e:0x30],'big')==sum(b[0x10:0x2e])&0xffff
report_path=R/'reports/iteration4-2gb-disk.json';report=json.loads(report_path.read_text());report.update(cmos_geometry_updated=True,cmos_checksum_valid=True,cmos_backup=str(backup),bios_capacity_translation_validated=False);report_path.write_text(json.dumps(report,indent=2));print('Private CMOS matches 4390/16/63 geometry; checksum valid')
