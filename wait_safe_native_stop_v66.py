"""Wait for a candidate HAL stop; certify it freshly before closing this VM."""
import json,sys,time
from storage_budget_v66 import OUT
from qualify_safe_native_stop_v66 import main as qualify

def main(number):
    case=OUT/'original-boot'/f'run{number:02d}';began=time.monotonic();print('WAITING_FOR_FRESH_NATIVE_HALT_QUALIFICATION',flush=True)
    while time.monotonic()-began<1800:
        assert not (case/'result.json').exists(),'Original observer ended unexpectedly'
        lines=(case/'historical-watch.jsonl').read_text().splitlines()
        try:row=json.loads(lines[-1])
        except (IndexError,json.JSONDecodeError):time.sleep(1);continue
        if row.get('linear_PC')==0x80066b8d and row.get('IF_enabled') is False:
            qualify(number);return
        time.sleep(1)
    raise RuntimeError('Native stop not yet qualified; VM was not closed')

if __name__=='__main__':main(int(sys.argv[1]))
