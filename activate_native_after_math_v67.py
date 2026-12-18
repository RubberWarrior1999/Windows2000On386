"""Continue only the exact stopped, clean run17 archive; no dirty exception."""
import json
from pathlib import Path
import activate_campaign_v67 as activate
from qualify_reference_v67 import qualify
from recover_windows_v57x import FAT16
from v67_common import OUT,WORK,sha


def main(label='v67-math-functional-host-video-certificate-missing'):
    assert label in ['v67-math-functional-host-video-certificate-missing','v67-native-followup-observer-name-collision']
    folder=OUT/'native-after-math';p=folder/'build.json';b=json.loads(p.read_text())
    archive_path=OUT/'slot-archives'/(label+'.json')
    archive=json.loads(archive_path.read_text());assert archive['roundtrip_verified']
    assert sha(archive['manifest'])==archive['manifest_SHA256']
    assert sha(WORK/'disk.img')==archive['disk_SHA256']
    assert qualify(WORK/'disk.img')['status']=='PASS_REFERENCE_GATES'
    fs=FAT16(WORK/'disk.img')
    try:assert b['expected_marker'] not in fs.files
    finally:fs.close()
    b.update(parent_archive=str(archive_path),parent_archive_SHA256=sha(archive_path),
             parent_disk_SHA256=archive['disk_SHA256'],same_working_volume_retained=True,
             qualified_seed_ancestor_SHA256='6bd3e45f15b5b9c783780dcdfd7a22d838772188804f3fbbf405b28485d1fc35')
    p.write_text(json.dumps(b,indent=2));activate.REFERENCE_SHA=archive['disk_SHA256'];activate.main('native-after-math')
    active=folder/'active-build.json';b=json.loads(active.read_text());b['prepared_only']=False
    b['activation_state']='ACTIVATED_NOT_YET_STARTED';b.pop('original_prepared_not_executed',None)
    active.write_text(json.dumps(b,indent=2));print('NATIVE_AFTER_MATH_ACTIVATED_SAME_CLEAN_VOLUME')


if __name__=='__main__':main()
