from pathlib import Path
import hashlib,importlib.util
def qualify_local(identity,requested,observed):
    if identity.get('project')!='win2000-386-plan' or identity.get('engine_sha256')!=observed.get('engine_sha256'):raise ValueError('Foreign identity')
    path=Path(__file__).resolve().parents[2]/'x86-cpu-qualification-v2/qualification.py'
    if hashlib.sha256(path.read_bytes()).hexdigest()!='85cb9017142fbda3c02fbbf5c363bc16dd9bfce76f2fe724abb91d602a1857d0':raise ValueError('Changed model requires requalification')
    spec=importlib.util.spec_from_file_location('local_gate_v2',path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m.qualify(requested,observed)
