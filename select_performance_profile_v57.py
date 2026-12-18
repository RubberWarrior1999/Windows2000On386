"""Read-only host gate; never identifies compatible hardware from Windows D1."""
import argparse,configparser,hashlib,json
from pathlib import Path
R=Path(__file__).resolve().parent
QUALIFIED_SHA='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
QUALIFIED=[('asus386','am386dx',40000000,1),('486sp3g','i486dx2',66666666,2),('486sp3g','idx4',100000000,3),
    ('486sp3g','am5x86',133333333,4),('486sp3g','am5x86',160000000,4)]
NAMES={'generic':'generic-original-diagnostic','single-MUL':'86box52-single-MUL','precomputed':'86box52-precomputed','skip-test':'86box52-skip-test'}
def choose(requested,executable_sha,config,project='Windows2000-v57'):
    try:match=(config.get('machine'),config.get('cpu_family'),int(config.get('cpu_speed',0)),int(config.get('cpu_multi',0)))
    except (TypeError,ValueError):match=None
    accepted=requested in NAMES and project=='Windows2000-v57' and executable_sha==QUALIFIED_SHA and config.get('cpu_use_dynarec')=='0' and match in QUALIFIED
    return dict(selected=NAMES[requested] if accepted else 'STRICT_SOURCE_NO_CHANGES',experimental_components_allowed=accepted,
        reason='Exact local86Box5.2 interpreter and CPU configuration match the completed tests' if accepted else 'Unverified host, CPU, engine mode or project: preserve original source and original diagnostic',
        diagnostic_exception_allowed=accepted and requested!='generic',Windows_D1_identification_used_as_evidence=False,
        physical_hardware_qualified=False,integration_permission_transferred_to_other_projects=False,
        scope='Component selection plan only; no ISO, disk, installation or production promotion is performed')
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--profile',choices=NAMES,default='generic');parser.add_argument('--emulator',type=Path,required=True);parser.add_argument('--config',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    h=hashlib.sha256()
    with args.emulator.open('rb') as stream:
        for chunk in iter(lambda:stream.read(4<<20),b''):h.update(chunk)
    config=configparser.ConfigParser(interpolation=None);config.read(args.config,encoding='utf-8-sig');result=choose(args.profile,h.hexdigest(),dict(config['Machine']))
    if result['experimental_components_allowed']:
        manifest=R/'installer-v57-performance-lab/profiles'/result['selected']/'profile.json';result['profile_manifest']=str(manifest)
        result['profile_manifest_sha256']=hashlib.sha256(manifest.read_bytes()).hexdigest()
    args.output.parent.mkdir(parents=True,exist_ok=True);args.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8');print(result['selected'])
if __name__=='__main__':main()
