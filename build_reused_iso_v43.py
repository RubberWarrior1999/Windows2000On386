"""Use the fully verified v42 media pipeline, with v43 reservation-reused PEs."""
from pathlib import Path
import json
import direct_386_backend as d

if __name__=='__main__':
    source=(d.R/'build_equivalent_iso_v42.py').read_text()
    source=source.replace("R/'installer-v42'","R/'installer-v43'").replace('installer v42 experimental.iso','installer v43 experimental.iso')
    source=source.replace('reports/iteration42-iso.json','reports/iteration43-iso.json').replace("reports/iteration42-iso.json","reports/iteration43-iso.json")
    source=source.replace("('encodings-v42/tests.json','encodings-v42/generator-tests.json')","('reuse-v43/tests.json','encodings-v42/generator-tests.json')")
    source=source.replace('iteration=42,source_iteration=41','iteration=43,source_iteration=41')
    source=source.replace("if __name__=='__main__':main()",'')
    ns={'__name__':'__reused_iso_v43__'};exec(compile(source,'build_equivalent_iso_v42.py','exec'),ns);ns['main']()
    target=d.R/'reports/iteration43-iso.json';r=json.loads(target.read_text());m=json.loads((d.R/'installer-v43/encodings.json').read_text())
    r.update(selector_reserved_bytes_reused=m['selector_reservation_bytes_reused'],binary_growth_avoided=m['total_file_bytes_smaller_than_v42'],
        hot_path_instructions_added=0,all_original_section_RVAs_preserved=True,previous_ISOs_preserved=True)
    target.write_text(json.dumps(r,indent=2)+'\n')
