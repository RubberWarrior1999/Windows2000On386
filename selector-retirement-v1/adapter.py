from pathlib import Path
import hashlib,importlib.util
PROJECT='win2000-386-plan'
MODEL_SHA256='f9a45fcc45ac435ba667c57100db19d612dd2ae0e2561c24c5f955cf2ac4f3cc'
def assess(identity,evidence):
    if identity.get('project')!=PROJECT:raise ValueError('Foreign project identity')
    path=Path(__file__).resolve().parents[2]/'x86-selector-retirement-v1/selector_contract.py'
    if hashlib.sha256(path.read_bytes()).hexdigest()!=MODEL_SHA256:raise ValueError('Requalify changed model')
    spec=importlib.util.spec_from_file_location('local_selector_gate',path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    return m.assess(identity,evidence)
