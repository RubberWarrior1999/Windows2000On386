from pathlib import Path
import hashlib,importlib.util,json
HERE=Path(__file__).resolve().parent
PROJECT='win2000-386-plan'
def model():
    manifest=json.loads((HERE/'manifest.json').read_text());source=HERE.parents[1]/'x86-image-layers-v1/image_layers.py'
    if hashlib.sha256(source.read_bytes()).hexdigest()!=manifest['model_sha256']:raise ValueError('Requalify changed model')
    spec=importlib.util.spec_from_file_location('local_image_layers',source);m=importlib.util.module_from_spec(spec)
    import sys;sys.modules[spec.name]=m;spec.loader.exec_module(m);return m
def create(identity,rva,disk,loaded,loader_evidence):
    return model().Layers(PROJECT,identity,rva,disk,loaded,loader_evidence)
