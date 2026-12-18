"""Archived board/RAM/IDE geometry and post-default CMOS, all source-qualified."""
import json,re
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT
from run_contracts_perf_v65_r2 import PROFILES


def configure(vm,profile,case):
    assert profile in ['dx2','dx4','am5x86-133','am5x86-160']
    machine,family,hz,multi,fpu=PROFILES[profile];path=vm/'86box.cfg';text=path.read_text();old=sha(path)
    for key,value in dict(machine=machine,cpu_family=family,cpu_speed=hz,cpu_multi=multi,fpu_type=fpu,mem_size=131072,hdc_1='none').items():
        text,n=re.subn(r'^'+key+r'\s*=.*$',key+' = '+str(value),text,flags=re.M);assert n==1,(key,n)
    assert 'time_sync = disabled' in text and 'hdd_01_parameters = 63, 16, 4390, 0, ide' in text and '.iso' not in text.lower()
    source=R/'reports/performance-v59/windows/v65r2-consumer-b7/vm/nvr/486sp3g.nvr'
    expected=json.loads((OUT/'CMOS/repair-receipt.json').read_text())['source_SHA256'];assert sha(source)==expected
    data=source.read_bytes();assert len(data)==128 and data[9]==0x94 and data[0x32]==0x19 and data[0x12]==0xf0 and data[0x19]==47
    table=json.loads((OUT/'CMOS/checksum-table.json').read_text())
    for entry in table['entries']:
        lo,hi,dest=(entry[k] for k in ('start','end','destination'));assert sum(data[lo:hi+1])&65535==int.from_bytes(data[dest:dest+2],'big')
    path.write_text(text);(vm/'nvr/486sp3g.nvr').write_bytes(data)
    receipt=dict(profile=profile,machine=machine,family=family,hz=hz,multiplier=multi,memory_bytes=128<<20,
        before_config_SHA256=old,after_config_SHA256=sha(path),CMOS_source=str(source),CMOS_source_SHA256=expected,
        CMOS_all4checksums_valid=True,RTC_year=1994,RTC_century=19,
        difference_from_failed_input='Use source-qualified post-default CMOS rather than repeatedly reinstalling the pre-POST2026/century19 input',
        private_disk_reused=True,no_new_RAW=True,physical_hardware_certified=False)
    (case/'profile-config.json').write_text(json.dumps(receipt,indent=2));return receipt
