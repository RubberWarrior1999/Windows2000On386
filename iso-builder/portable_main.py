"""Windowed portable entry point; no external Python installation required."""
import json,os,sys,traceback
from pathlib import Path

def main():
    if sys.stdout is None:sys.stdout=open(os.devnull,'w')
    if sys.stderr is None:sys.stderr=open(os.devnull,'w')
    if len(sys.argv)==1:sys.argv.append('--gui')
    try:
        import build_iso
        return build_iso.main()
    except Exception as exc:
        record=dict(status='failed',error=type(exc).__name__+': '+str(exc),traceback=traceback.format_exc())
        for flag in ['--result-json','--self-test-report']:
            if flag in sys.argv:
                try:Path(sys.argv[sys.argv.index(flag)+1]).write_text(json.dumps(record,indent=2),encoding='utf8')
                except Exception:pass
                return 1
        if '--gui' in sys.argv:
            from tkinter import messagebox
            messagebox.showerror('Windows2000On386',record['error'])
        else:print(record['error'],file=sys.stderr)
        return 1

if __name__=='__main__':raise SystemExit(main())
