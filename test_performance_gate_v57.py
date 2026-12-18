"""Fail-closed host selection and preservation of the generic diagnostic."""
import performance_v57 as p
import select_performance_profile_v57 as gate

def main():
    rows=[]
    for machine,family,speed,multi in gate.QUALIFIED:
        config=dict(machine=machine,cpu_family=family,cpu_speed=str(speed),cpu_multi=str(multi),cpu_use_dynarec='0')
        for requested in gate.NAMES:
            result=gate.choose(requested,gate.QUALIFIED_SHA,config);assert result['experimental_components_allowed']
            assert result['diagnostic_exception_allowed']==(requested!='generic');rows.append(dict(name=family+str(speed)+'-'+requested,status='PASS'))
    config=dict(machine='asus386',cpu_family='am386dx',cpu_speed='40000000',cpu_multi='1',cpu_use_dynarec='0')
    bad=[('unknown-executable','0'*64,config,'Windows2000-v57'),('dynarec',gate.QUALIFIED_SHA,dict(config,cpu_use_dynarec='1'),'Windows2000-v57'),
        ('unknown-CPU',gate.QUALIFIED_SHA,dict(config,cpu_family='i386sx'),'Windows2000-v57'),('D1-is-not-a-gate',gate.QUALIFIED_SHA,dict(cpu_stepping='D1'),'Windows2000-v57'),
        ('foreign-project',gate.QUALIFIED_SHA,config,'NT4'),('malformed-config',gate.QUALIFIED_SHA,dict(config,cpu_speed='unknown'),'Windows2000-v57')]
    for name,sha,cfg,project in bad:
        result=gate.choose('skip-test',sha,cfg,project);assert result['selected']=='STRICT_SOURCE_NO_CHANGES' and not result['diagnostic_exception_allowed'];rows.append(dict(name=name,status='PASS'))
    diag=p.read(p.O/'diagnostic-variants.json')
    for site in diag['sites']:
        path=p.R/'installer-v57-performance-lab/profiles/generic-original-diagnostic'/site['module'];q=p.d.pefile.PE(str(path),fast_load=True)
        assert q.get_data(site['outer_rva'],46).hex()==site['original']
    p.dump(p.O/'profile-gate-tests.json',dict(status='PASS',cases=rows,generic_original_diagnostics_preserved=True,
        gate_is_offline_host_selection_not_guest_detection=True,strict_reference_changed=False))
    print('PERFORMANCE PROFILE GATE PASS',len(rows),'cases; generic diagnostics unchanged')
if __name__=='__main__':main()
