"""Change one standard config key on the stopped, activated private slot."""
import configparser
import json
from perf_storage_v59 import locked_read
from select_performance_profile_v57 import choose
from emulator_prefetch_v67 import EXE,EXPECTED
from v67_common import OUT,WORK,sha


def main(name='waitstate-control'):
    assert name in ['waitstate-control','math-functional','math-timing','installed-msvcrt-functional','installed-msvcrt-timing']
    qualification=None
    if name!='waitstate-control':
        qualification=OUT/'original-boot/run16/waitstate-control-binding-audit.json'
        q=json.loads(qualification.read_text())
        assert q['status']=='WAITSTATE_CONTROL_BINDING_AND_HOST_PROFILE_PASS'
        assert q['same_qualified_seed_SHA256']=='6bd3e45f15b5b9c783780dcdfd7a22d838772188804f3fbbf405b28485d1fc35'
    folder=OUT/name;active=folder/'active-build.json';b=json.loads(active.read_text())
    assert not (folder/'configuration-receipt.json').exists()
    assert b['activation_state']=='ACTIVATED_NOT_YET_STARTED' and sha(EXE)==EXPECTED
    cfg=WORK/'86box.cfg';before=cfg.read_text(encoding='utf-8-sig')
    # 86Box allows global keys before the first named section.
    parsed=configparser.ConfigParser(interpolation=None);parsed.read_string('[__global__]\n'+before)
    assert not parsed.has_option('Machine','cpu_waitstates'),'Control must start at the archived default'
    assert choose('precomputed',EXPECTED,dict(parsed['Machine']))['diagnostic_exception_allowed']
    assert parsed.get('Machine','machine')=='asus386' and parsed.getint('Machine','mem_size')==32768
    with locked_read(WORK/'disk.img'):
        disk_sha=sha(WORK/'disk.img');assert disk_sha==b['expected_disk_SHA256']
        marker='[Machine]';assert before.count(marker)==1
        after=before.replace(marker,marker+'\ncpu_waitstates = 1',1)
        p=configparser.ConfigParser(interpolation=None);p.read_string('[__global__]\n'+after)
        prior={s:dict(parsed[s]) for s in parsed.sections()};now={s:dict(p[s]) for s in p.sections()}
        assert now['Machine'].pop('cpu_waitstates')=='1' and now==prior
        gate=choose('precomputed',EXPECTED,dict(p['Machine']));assert gate['diagnostic_exception_allowed']
        cfg.write_text(after,encoding='utf-8-sig');assert sha(WORK/'disk.img')==disk_sha
    receipt=dict(before_text_SHA256=__import__('hashlib').sha256(before.encode()).hexdigest(),
                 after_file_SHA256=sha(cfg),changed_keys=['Machine.cpu_waitstates'],before_default=0,after=1,
                 disk_SHA256_unchanged=disk_sha,emulator_SHA256=EXPECTED,emulator_binary_modified=False,
                 kernel_and_HAL_modified=False,performance_profile_host_gate=gate,
                 profile_gate_is_not_a_new_kernel_selection=True,
                 intended_prediction='Prefetch2 at all four checkpoints; reduced warm/cold calibration difference',
                 global_optimization_admitted=False)
    if qualification:
        receipt.update(measurement_profile_qualification=str(qualification),
                       measurement_profile_qualification_SHA256=sha(qualification),
                       canonical_reference_configuration_not_changed=True,
                       scope='Consumer-specific follow-up on the qualified memory-timing profile, not baseline promotion',
                       intended_prediction='Use the run16-qualified waitstate profile; the functional follow-up makes no new calibration or profitability claim')
    (folder/'configuration-receipt.json').write_text(json.dumps(receipt,indent=2))
    b['configuration_receipt']=str(folder/'configuration-receipt.json');b['configuration_receipt_SHA256']=sha(folder/'configuration-receipt.json')
    active.write_text(json.dumps(b,indent=2));print('WAITSTATE_CONTROL_CONFIGURED_PRIVATE_SLOT_ONLY')


if __name__=='__main__':main()
