"""Run the actual prelaunch-frozen analysis, with the live parser source bound."""
import json
import runpy
import sys
from pathlib import Path
from v67_common import OUT,sha


def main(number=22):
    case=OUT/'original-boot'/f'run{number:02d}'
    b=json.loads((case/'build.json').read_text())
    assert (case/'result.json').exists(),'Do not decide before the finite campaign closes'
    analysis=Path(b['cost_analyzer_source'])
    assert sha(analysis)==b['cost_analyzer_source_SHA256']
    assert sha(Path(__file__).with_name('matched_api_timing_v67.py'))==b['matched_parser_source_SHA256']
    assert sha(b['matched_parser_source'])==b['matched_parser_source_SHA256']
    sys.argv=[str(analysis),str(number)]
    runpy.run_path(str(analysis),run_name='__main__')


if __name__=='__main__':main(int(sys.argv[1]) if len(sys.argv)>1 else 22)
