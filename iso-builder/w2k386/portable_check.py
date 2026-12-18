"""Exercise bundled resources, native CAB processing and Tk without OS media."""
from pathlib import Path
import gzip,hashlib,importlib.metadata,io,json,sys,unittest

def run(app,output):
    app=Path(app);profile=json.loads((app/'profiles/w2k386.json').read_text(encoding='utf8'));paths=set()
    for row in profile['components']:
        for origin in row['inputs']:
            p=(app/origin['recipe']).resolve();assert p.is_relative_to(app.resolve())
            raw=p.read_bytes();assert hashlib.sha256(raw).hexdigest()==origin['recipe_sha256']
            recipe=json.loads(gzip.decompress(raw));assert recipe['input_sha256']==origin['sha256'] and recipe['output_sha256']==row['target_sha256'];paths.add(p)
    import test_builder
    stream=io.StringIO();suite=unittest.defaultTestLoader.loadTestsFromModule(test_builder)
    result=unittest.TextTestRunner(stream=stream,verbosity=2).run(suite)
    import tkinter as tk
    from .gui import Application
    root=tk.Tk();root.withdraw()
    try:
        ui=Application(root,app);root.update_idletasks();title=root.title();assert 'Windows2000On386' in title
        assert not ui.running and ui.values['source'].get()==''
        tk_version=str(root.tk.call('info','patchlevel'))
    finally:root.destroy()
    record=dict(status='passed' if result.wasSuccessful() else 'failed',frozen=bool(getattr(sys,'frozen',False)),python=sys.version,pycdlib=importlib.metadata.version('pycdlib'),tk=tk_version,profile_components=len(profile['components']),unique_recipes_verified=len(paths),tests_run=result.testsRun,failures=len(result.failures),errors=len(result.errors),test_output=stream.getvalue(),windows_media_used=False,VM_started=False)
    Path(output).write_text(json.dumps(record,indent=2),encoding='utf8')
    return 0 if result.wasSuccessful() else 1
