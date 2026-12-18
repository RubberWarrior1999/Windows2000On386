"""Add one finite real public API matrix before executing the prepared campaign."""
import json
from pathlib import Path
from v67_common import *
import rebuild_campaign_v67

def main():
    folder=OUT/'crypto-public';prior=json.loads((folder/'build.json').read_text());source=Path(prior['source'])
    saved=R/'guest_crypto_public_v67_functional_prepared.c';assert not saved.exists();saved.write_bytes(source.read_bytes())
    text=source.read_text();anchor='#include "crypto_recovery_v67.h"';assert text.count(anchor)==1
    text=text.replace(anchor,anchor+'\n#include "crypto_api_timing_v67.h"')
    anchor='DWORD i;for(i=0;i<48;i++){v66_rows[i][0]=i;v66_rows[i][31]=fnv((BYTE*)v66_rows[i],124);}'
    assert text.count(anchor)==1;text=text.replace(anchor,anchor+'for(i=0;i<48;i++){v67_crypto_timing[i][0]=i;v67_crypto_timing[i][31]=fnv((BYTE*)v67_crypto_timing[i],124);}')
    text=text.replace('static DWORD failures;','extern DWORD v67_crypto_timing[48][32];\nstatic DWORD failures;')
    anchor='    if(!boot_second){boot_can_reboot=boot_stamp();';assert text.count(anchor)==1
    text=text.replace(anchor,'    crypto_public_timing();checkpoint(6);\n'+anchor)
    source.write_text(text)
    prior['expected_phases']=[2,6,4,2,6,3];prior['has_timed_work']=True
    prior['source_headers'].append(dict(path=str(R/'crypto_api_timing_v67.h'),SHA256=sha(R/'crypto_api_timing_v67.h')))
    prior['additional_live_windows'][0]['phase_bytes']['6']=prior['additional_live_windows'][0]['phase_bytes']['4'];prior['additional_live_windows'][1]['phase_bytes']['6']=prior['additional_live_windows'][1]['phase_bytes']['4']
    prior['additional_record_tables']=[dict(key='crypto_timing_records',symbol='_v67_crypto_timing',VA=0,count=48)]
    prior['timed_subject']='CertDuplicateCertificateContext + CertFreeCertificateContext on one held real DER certificate; composite API cost, not exclusive cycles or whole-system savings'
    (folder/'build.json').write_text(json.dumps(prior,indent=2));rebuild_campaign_v67.main('crypto-public','real-api-timing-r3')

if __name__=='__main__':main()
