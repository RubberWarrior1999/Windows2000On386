"""Create versioned work scripts without rewriting the v15 artifacts."""
from pathlib import Path
R=Path(__file__).resolve().parent
for source,target in [('prepare_installed_v15.py','prepare_installed_v16.py'),('check_lsass_runtime_v15.py','check_lsass_runtime_v16.py'),('summarize_iteration15.py','summarize_iteration16.py'),('test_expansion_v15.py','test_expansion_v16.py')]:
 p=R/target;assert not p.exists()
 text=(R/source).read_text()
 if source=='prepare_installed_v15.py':
  text=text.replace('v15','v16').replace('iteration15','iteration16').replace('v14','v15')
 elif source=='summarize_iteration15.py':
  text=text.replace('v15','v16').replace('iteration15','iteration16').replace('iteration=15','iteration=16').replace('prior_v14','prior_v15')
  text=text.replace("assert any(x['module']=='esent.dll' and x['rva']=='0x60f4d' for x in native['results'])", "assert any(x['module']=='esent.dll' and x['rva']=='0x60f4d' for x in native['results'])\nassert any(x['module']=='afd.sys' and x['rva']=='0x1166d' for x in native['results'])")
  text=text.replace("ESENT_reviewed_sites=52", "ESENT_reviewed_sites=52,AFD_second_fault_included=True")
 elif source=='test_expansion_v15.py':
  text=text.replace('v15','v16').replace('iteration15','iteration16').replace('--iteration=15','--iteration=16')
  text=text.replace("assert len(review['esent_reviews'])==52", "assert review['all_installed_sys_accounted']")
  text=text.replace("('afd.sys',0x125e6,0xfeba1000)", "('afd.sys',0x1166d,0xfec41000),('afd.sys',0x125e6,0xfeba1000)")
 else:text=text.replace('v15','v16')
 p.write_text(text)
print('Versioned build/test/deployment helpers created for iteration 16')
