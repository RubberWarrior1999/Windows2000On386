"""New runtime directory-size evidence; preserve the failed disk unchanged."""
import gzip,hashlib,json,struct
from v67_common import *
from recover_windows_v57x import FAT16
from portable_arithmetic_proofs_v56 import dependency
from qualify_reference_v67 import qualify

def main():
    case=OUT/'original-boot/run06';rows=[json.loads(line) for line in (case/'historical-watch.jsonl').read_text().splitlines()]
    good=1650448;bad=1769472;first=next(i for i,r in enumerate(rows) if r.get('WIN32K_file_bytes')==bad)
    changes=[]
    for i,r in enumerate(rows):
        if not changes or r.get('WIN32K_file_bytes')!=changes[-1]['bytes']:changes.append(dict(index=i,unix=r['unix'],bytes=r.get('WIN32K_file_bytes')))
    fs=FAT16(WORK/'disk.img')
    try:
        raw=fs.content('/WINNT.1/SYSTEM32/WIN32K.SYS');clusters=fs.clusters(fs.files['/WINNT.1/SYSTEM32/WIN32K.SYS']['cluster'])
    finally:fs.close()
    assert len(raw)==bad;pe=dependency('pefile').PE(data=raw)
    prefix=hashlib.sha256(raw[:good]).hexdigest();tail=raw[good:]
    gate=qualify(WORK/'disk.img',require_clean=False);(case/'post-failure-integrity-gates.json').write_text(json.dumps(gate,indent=2))
    before=json.loads((OUT/'native-confirmation/activation-gate.json').read_text())['components']['WIN32K.SYS'];assert before['valid'] and before['bytes']==good
    result=dict(status='NEW_RUNTIME_WIN32K_LENGTH_RECURRENCE_CONFIRMED',input_component=before,first_observed_bad=rows[first],last_observed_good=next((r for r in reversed(rows[:first]) if r.get('WIN32K_file_bytes')==good),None),observation_window=rows[max(0,first-4):first+5],size_transitions=changes,post_close_bytes=len(raw),post_close_SHA256=hashlib.sha256(raw).hexdigest(),original_prefix_SHA256=prefix,original_prefix_exact=prefix=='414cc2568ba7f11fa58490060c947477f44d6218e6c52e01deea1bbe8a364a92',appended_bytes=len(tail),appended_all_zero=not tail.strip(b'\0'),PE_SizeOfImage=pe.OPTIONAL_HEADER.SizeOfImage,PE_SizeOfImage_equals_new_file_size=pe.OPTIONAL_HEADER.SizeOfImage==len(raw),chain_clusters=len(clusters),observations_are_sampled_not_writer_traces=True,writer_identified=False,Autochk_kernel_MM_WFP_or_emulator_responsibility_not_proven=True,prior_reference_preserved=True,failed_working_disk_not_repaired_or_reset=True)
    (case/'WIN32K-recurrence-analysis.json').write_text(json.dumps(result,indent=2));print(json.dumps({k:result[k] for k in ['status','post_close_bytes','original_prefix_exact','appended_bytes','appended_all_zero','PE_SizeOfImage','PE_SizeOfImage_equals_new_file_size','size_transitions','writer_identified']},indent=2),flush=True)
    from render_vga_diagnostic_v66 import render
    paths=[]
    for row in [rows[max(0,first-1)],rows[first],rows[-1]]:
        path=row.get('VRAM_archive')
        if not path:
            idx=rows.index(row);path=next((r.get('VRAM_archive') for r in reversed(rows[:idx+1]) if r.get('VRAM_archive')),None)
        if path and path not in paths:
            paths.append(path);print('DIAGNOSTIC_FRAME',render(Path(path)),flush=True)

if __name__=='__main__':main()
