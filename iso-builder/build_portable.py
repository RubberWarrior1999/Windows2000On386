"""Build the Windows x64 GUI executable with the existing Python environment."""
from pathlib import Path
import os,subprocess,sys

def main():
    app=Path(__file__).resolve().parent;out=app.parent/'packaging'
    args=[sys.executable,'-m','PyInstaller','--noconfirm','--onefile','--windowed','--noupx',
          '--name','Windows2000On386-ISO-Builder','--distpath',str(out/'dist'),
          '--workpath',str(out/'build'),'--specpath',str(out),
          '--paths',str(app),'--paths',str(app/'vendor'),
          '--copy-metadata','pycdlib','--hidden-import','test_builder',
          '--add-data',str(app/'profiles')+':profiles','--add-data',str(app/'patches')+':patches',
          '--add-data',str(app/'third-party')+':third-party',
          '--add-data',str(app/'CREDITS.md')+':.',
          '--add-data',str(app/'vendor/pycdlib-1.22.0.dist-info/licenses')+':pycdlib-1.22.0.dist-info/licenses',
          str(app/'portable_main.py')]
    subprocess.run(args,cwd=app,check=True,env={**os.environ,'PYTHONPATH':str(app/'vendor')})

if __name__=='__main__':main()
