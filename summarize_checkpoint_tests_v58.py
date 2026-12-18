"""Bind completed component observations to independent checkpoint copies.

This is an evidence summary, not a combined-run or long-term stability certificate.
Inherited guest logs are deliberately excluded from acceptance.
"""
import hashlib,json,re
from pathlib import Path
from investigate_boot_v58 import OUT

def read(path):return json.loads(path.read_text(encoding='utf-8'))
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    checkpoint=OUT/'protected-am386-explorer/MILESTONE-VERIFIED.json';protected=read(checkpoint)
    labels=['checkpoint-graphics-r2','checkpoint-load-child','checkpoint-applications','checkpoint-child-drive']
    records=[];texts={}
    for label in labels:
        folder=OUT/'windows'/label;result_path=folder/'result.json';plan_path=folder/'plan.json'
        result=read(result_path);plan=read(plan_path)
        assert result['stopped_snapshot'],label
        assert plan['source_checkpoint_sha256']==protected['disk_SHA256'],label
        assert all(plan[k] is False for k in ['VGA_modified','kernel_modified','CPU_configuration_modified','strict_modified','ISO_attached'])
        assert len(plan['changes'])==1 and plan['changes'][0]['path'].endswith('/STARTUP/B43PROBE.EXE')
        logs=dict(result.get('checkpoint_probe_logs',{}));collected=folder/'collected-probe-logs.json'
        if collected.exists():
            additional=read(collected);assert additional['result_SHA256']==sha(result_path);logs.update(additional['logs'])
        vga_path=OUT/'runtime'/('v58-'+label+'-VGA-sessions.json');vga=read(vga_path)
        observations=vga['physical_exact_stub_observations']+vga.get('pagefile_exact_stub_observations',[])
        states=[x['state'] for x in observations]
        assert vga['frozen'] and vga['all_thirteen_match'] and [1,1,3,1] in states,label
        assert any(p['name'].lower()=='explorer.exe' for p in result['processes']),label
        texts[label]=logs
        records.append(dict(label=label,result_SHA256=sha(result_path),plan_SHA256=sha(plan_path),probe_SHA256=plan['changes'][0]['after_sha256'],VGA_evidence_SHA256=sha(vga_path),VGA_states=states,all13=True,Explorer=True,elapsed_host_seconds=result['elapsed_seconds'],bugcheck=result.get('bugcheck'),own_probe_logs=logs))
    graphics=texts[labels[0]]['/B58MR2.TXT'];load=texts[labels[1]].get('/B58LOD.TXT','');apps=texts[labels[2]]['/B58APP.TXT'];child=texts[labels[3]].get('/B58DRV.TXT','')
    formats={str(n):bool(re.search(r'^FORMAT='+str(n)+r' PASS\r?$',graphics,re.M)) for n in [1,4,8,16,24,32]}
    mirrors=graphics.count('MIRROR_H_V_HV PASS')==6
    load_values=re.search(r'LOAD_ROUNDS=(\d+) ELAPSED_MS=(\d+)',load)
    load_complete='END V58 SUSTAINED LOAD PASS' in load and load_values is not None and int(load_values[2])>=180000
    child_modes=[]
    for match in re.finditer(r'BEGIN CHILD DIAGNOSTIC MODE=(\d+)(.*?)(?=BEGIN CHILD DIAGNOSTIC MODE=|\Z)',child,re.S):
        body=match[2];outputs=re.findall(r'CHILD_OUTPUT=([^\r\n]*)',body)
        passed='END CHILD DIAGNOSTIC PROCESS PASS' in body and 'WAIT=0 EXIT_QUERY_OK=1 EXIT_CODE=0' in body and any(x.strip()=='V58_CHILD_OK' for x in outputs) and 'NOT_PASS' not in body
        child_modes.append(dict(mode=int(match[1]),passed=passed,output_markers=outputs))
    subprocesses_passed=sorted(x['mode'] for x in child_modes)==[0,1] and all(x['passed'] for x in child_modes)
    report=dict(status='SEPARATE_COMPONENT_OBSERVATIONS_NOT_FULL_STABILITY_CERTIFICATE',checkpoint_certificate_SHA256=sha(checkpoint),source_disk_SHA256=protected['disk_SHA256'],copies=records,
        graphics=dict(formats=formats,all_six=all(formats.values()),three_mirrors_each_format=mirrors,text='TEXT PASS' in graphics,full_combined_probe_ended='END V58 MIRROR R2 GRAPHICS PASS' in graphics),
        sustained_graphics=dict(completed=load_complete,rounds=int(load_values[1]) if load_values else None,guest_elapsed_ms=int(load_values[2]) if load_values else None),
        applications=dict(arithmetic_5999='EXACT_HELPER_CASES=5999 PASS' in apps,time_roundtrips='TIME_ROUNDTRIPS PASS' in apps,concurrency='CONCURRENCY PASS' in apps,permission_query='PERMISSIONS PASS' in apps,COW='COW PASS' in apps,original_child_fixture_failed='FAIL CHILD_EXIT' in apps,corrected_child_modes=child_modes,corrected_children_passed=subprocesses_passed),
        limitations=['Separate copies and probe executions, not one uninterrupted complete suite','Permission query and FILE_MAP_COPY do not cover every page fault or COW race','No broad external application suite or prolonged stability certification','Guest milliseconds and host observation durations are different; no CPU performance comparison','Original failed logs and incomplete combined probe remain preserved'],production_approved=False,long_term_stability_certified=False)
    path=OUT/'checkpoint-component-results.json';assert not path.exists();path.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps({k:v for k,v in report.items() if k not in ['copies','limitations']},indent=2),flush=True)

if __name__=='__main__':main()
