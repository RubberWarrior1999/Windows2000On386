import json
from pathlib import Path
from corpus_ssa_worker_v57x import run,O,R
from combined_synthesis_v57x import run as synthesize
def main():
    rows=json.loads((R/'reports/performance-v57/arithmetic-components.json').read_text())['kernel32']
    for row in rows:
        project='win2000-kernel32-'+row['source_sha256'][:12]
        report=run(row['source'],project);synthesize(report,90)
if __name__=='__main__':main()
