from pathlib import Path
import hashlib,importlib.util
PROJECT='win2000-386-plan'
def qualify_local(identity,requested,observed):
    if identity.get('project')!=PROJECT:raise ValueError('Foreign project identity')
    if identity.get('engine_sha256')!=observed.get('engine_sha256'):raise ValueError('Foreign engine identity')
    path=Path(__file__).resolve().parents[2]/'x86-cpu-qualification-v1/qualification.py'
    if hashlib.sha256(path.read_bytes()).hexdigest()!='a9c61728d5a0c4b1d1f70fc97aaf2325eea6dc342d974265476f6946929afe2d':raise ValueError('Requalify changed regression')
    spec=importlib.util.spec_from_file_location('local_cpu_qualification',path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    return m.qualify(requested,observed)
