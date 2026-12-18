from pathlib import Path
import hashlib,importlib.util
def classify_local(identity,snapshot):
    if identity.get('project')!='win2000-386-plan':raise ValueError('Foreign project identity')
    file=Path(__file__).resolve().parents[2]/'x86-inspection-state-v1/inspection.py'
    if hashlib.sha256(file.read_bytes()).hexdigest()!='d98d3d8c4b76586ef2967d08f738cad423c5eee3262588e4f423aa678ceb1d34':raise ValueError('Changed model requires requalification')
    spec=importlib.util.spec_from_file_location('local_inspection',file);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);assert m.regression()
    return m.classify(snapshot)
