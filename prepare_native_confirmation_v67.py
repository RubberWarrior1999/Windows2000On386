"""One short cold confirmation over the preserved prolonged-test disk."""
import json
from pathlib import Path
from v67_common import *
import rebuild_campaign_v67

def main():
    folder=OUT/'native-confirmation';folder.mkdir(exist_ok=False)
    base=json.loads((OUT/'reference-stress/build.json').read_text())
    header=(R/'stability_reference_v67.h').read_text().replace('<600000','<10000')
    (R/'stability_native_confirmation_v67.h').write_text(header)
    text=Path(base['source']).read_text().replace('"stability_reference_v67.h"','"stability_native_confirmation_v67.h"').replace("p[6]='R'","p[6]='N'").replace('for(seq=2;seq<=3;seq++)','for(seq=3;seq<=3;seq++)')
    assert 'for(seq=3;seq<=3;seq++)' in text
    src=R/'guest_native_confirmation_v67.c';assert not src.exists();src.write_text(text)
    base['arguments']=[str(src) if a==base['source'] else a for a in base['arguments']];base['source']=str(src)
    base.update(expected_phases=[1,3],power_transition_phases=[3],stability_guest_ms_per_boot=10000,wall_budget_seconds=3600,parent_case='original-boot/run05',allow_native_autochk_dirty_input=True,expected_persistent_file_receipts=json.loads((OUT/'original-boot/run05/prolonged-persistence-receipts.json').read_text()),scope='Short native Autochk/desktop/shutdown confirmation over the archived disk after both prolonged workloads; original four checkpoints and interrupted host result are preserved')
    base['source_headers']=[dict(path=str(R/n),SHA256=sha(R/n)) for n in ['stability_native_confirmation_v67.h','reference_threads_v67_r4.h','guest_storage_integrity_v66.c','native_boot_check_v66.h']]
    (folder/'build.json').write_text(json.dumps(base,indent=2));rebuild_campaign_v67.main('native-confirmation','short-native-r1')

if __name__=='__main__':main()
