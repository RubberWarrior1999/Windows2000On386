"""Stage a source-only recovery experiment, retaining native SFC unmodified."""
import hashlib,json,subprocess
from perf_storage_v59 import R,OUT,sha
from build_direct_iso_v31 import table

def main():
    dest=OUT/'persistence/source-aligned';dest.mkdir(exist_ok=False);original=dest/'original';verified=dest/'verified';original.mkdir();verified.mkdir()
    identity='af65830a7549367687b9c409b944f1d2aeae5db1e1d89a1f37707d1747f5dab4';cab=OUT/'persistence/source-inventory/protected'/(identity+'.cab');assert sha(cab)==identity
    kernel=R/'reports/performance-v57/extension/windows-recovery/kernel-source.exe';assert sha(kernel)=='edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e'
    commands=[]
    def run(args):
        p=subprocess.run(args,capture_output=True,creationflags=0x08000000);commands.append(dict(arguments=args,returncode=p.returncode));assert p.returncode==0,(args,p.stderr.decode(errors='replace'));return p
    run(['C:/Windows/System32/expand.exe','-F:*',str(cab),str(original)])
    members=table(cab.read_bytes());expected={};before={};changes=[]
    lines=['.OPTION EXPLICIT','.Set Cabinet=on','.Set Compress=on','.Set CompressionType=LZX','.Set CompressionMemory=21','.Set MaxDiskSize=0','.Set MaxCabinetSize=0','.Set CabinetNameTemplate=SP4.CAB',f'.Set DiskDirectoryTemplate="{dest}"',f'.Set RptFileName="{dest}/makecab.rpt"',f'.Set InfFileName="{dest}/makecab.inf"']
    for member in members:
        name=member['name'];source=original/name;before[name]=sha(source);payload=kernel if name.casefold()=='ntoskrnl.exe' else source;expected[name]=sha(payload)
        if payload==kernel:
            assert before[name]=='b4be2f47568ae153e26ccdea08fe2c12996757f3c9ed1879394894f4b3c13a9d';changes.append(dict(name=name,before=before[name],after=expected[name]))
        lines.append(f'"{payload}" "{name}"')
    assert len(changes)==1;ddf=dest/'build.ddf';ddf.write_text('\n'.join(lines)+'\n',encoding='cp1252');run(['C:/Windows/System32/makecab.exe','/F',str(ddf)])
    output=dest/'SP4.CAB';run(['C:/Windows/System32/expand.exe','-F:*',str(output),str(verified)]);actual={p.name:sha(p) for p in verified.iterdir() if p.is_file()};assert expected==actual;assert {x['name'] for x in table(output.read_bytes())}==set(expected)
    report=dict(status='SOURCE_ONLY_EXPERIMENT_STAGED_NOT_INSTALLED',input_CAB_SHA256=identity,output_CAB_SHA256=sha(output),kernel_SHA256=sha(kernel),changes=changes,members=len(expected),unchanged_members=sum(before[n]==expected[n] for n in expected),member_SHA256=expected,roundtrip_verified=True,commands=commands,SFC_modified=False,protection_disabled=False,cache_created=False,ISO_modified=False,installed_in_guest=False,source_acceptance_or_persistence_certified=False,scope='First selective hypothesis: keep recovery payload consistent with the exact installed kernel. Does not establish that native SFC accepts the modified kernel, avoids repeated restoration, or prevents another source from replacing it.')
    (dest/'manifest.json').write_text(json.dumps(report,indent=2));print('Recovery CAB staged:',len(expected),'members;',report['unchanged_members'],'unchanged; no installation')

if __name__=='__main__':main()
